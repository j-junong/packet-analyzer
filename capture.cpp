#include <iostream>
#include <pcap.h>
#include <cstdint>
#include <cstdio>
#include <map>
#include <set>
#include <ctime>
#include <string>
#include "json.hpp"
#include <fstream>
#include <vector>
#include "src/headers.h"
#include "src/flow-tracker.h"

std::ofstream alert_file;

using json = nlohmann::json;

struct ScanKey {
    uint32_t src_ip;
    uint32_t dst_ip;

    bool operator<(const ScanKey& other) const {
        return std::tie(src_ip, dst_ip) < std::tie(other.src_ip, other.dst_ip);
    }
};

struct ScanTracker {
    std::map<uint16_t, time_t> ports_seen; // Map of dstination ports to the last time they were seen
    bool alerted = false; // Flag to indicate if this source-dstination pair has been alerted
};

std::map<ScanKey, ScanTracker> scan_table; // Map to track potential scans

std::string iso8601_now() {
    time_t now = time(nullptr);
    char buf[32];
    struct tm tm_utc;
    gmtime_r(&now, &tm_utc);
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    return std::string(buf);
}

const size_t SCAN_PORT_THRESHOLD = 15; // Number of unique ports to trigger a scan alert
const time_t SCAN_WINDOW_SECONDS = 10; // Time window in seconds to consider for scanning

void write_alert(const char* src_str, const char* dst_str, const std::vector<uint16_t>& ports_hit) {
    json alert;
    alert["timestamp"]      = iso8601_now();
    alert["detection_type"] = "port_scan";
    alert["severity"]       = "high";
    alert["src_ip"]         = src_str;
    alert["dst_ip"]        = dst_str;
    alert["evidence"] = {
        {"distinct_ports_hit", ports_hit.size()},
        {"window_seconds",     SCAN_WINDOW_SECONDS},
        {"ports",              ports_hit}
    };

    alert_file << alert.dump() << std::endl; // Write the JSON alert to the file
    alert_file.flush(); 
}

void check_port_scan(uint32_t src_ip, uint32_t dst_ip, uint16_t dst_port, const char* src_str, const char* dst_str) {
    ScanKey key{src_ip, dst_ip};
    ScanTracker& tracker = scan_table[key];

    time_t now = time(nullptr);
    tracker.ports_seen[dst_port] = now;  // Record the time this port was seen

    // Observations older than SCAN_WINDOW_SECONDS are removed
    for (auto it = tracker.ports_seen.begin(); it != tracker.ports_seen.end();) {
        if (now - it->second > SCAN_WINDOW_SECONDS) {
            it = tracker.ports_seen.erase(it);
        } else {
            ++it;
        }
    }

    if (tracker.ports_seen.size() >= SCAN_PORT_THRESHOLD && !tracker.alerted) {
        std::vector<uint16_t> ports_hit;
        for (const auto& [port, timestamp] : tracker.ports_seen) {
            ports_hit.push_back(port);
        }

        std::cout << "\n[ALERT] Port scan detected: " << src_str << " -> " << dst_str 
                  << " hit " << ports_hit.size() << " distinct ports\n" << std::endl;

        write_alert(src_str, dst_str, ports_hit);
        tracker.alerted = true; // Mark this source-dstination pair as alerted
    }

    // Reset alert if the number of ports drops below the threshold
    if (tracker.ports_seen.size() < SCAN_PORT_THRESHOLD) {
        tracker.alerted = false;
    }
}

void print_mac(const uint8_t* mac) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

// Callback function to handle captured packets (Signature fixed by libpcap)
void packet_handler(u_char* user, const struct pcap_pkthdr* header, const u_char* packet) {
    std::cout << "Original packet length = " << header->len << " bytes" << std::endl;

    // Check if the packet is long enough to contain an Ethernet header
    if (header->caplen < sizeof(EthernetHeader)) { 
        std::cout << "Packet too short for Ethernet header" << std::endl;
        return;
    }

    // Assign the packet data to an EthernetHeader pointer 
    const EthernetHeader* eth = reinterpret_cast<const EthernetHeader*>(packet);
    
    print_mac(eth->src_mac);
    std::cout << " -> ";
    print_mac(eth->dst_mac);
    std::cout << " (" << header->len << " bytes)" << std::endl;

    // Check if the packet is an IPv4 packet (Ethertype 0x0800)
    if (ntohs(eth->ethertype) != 0x0800) {
        std::cout << "Not an IPv4 packet" << std::endl;
        return;
    }

    if (header->caplen < sizeof(EthernetHeader) + sizeof(IPv4Header)) {
        std::cout << "Packet too short for IPv4 header" << std::endl;
        return;
    }

    // Start at the end of the Ethernet header to get the start of the IPv4 header (pointer arithmetic)
    const IPv4Header* ip = reinterpret_cast<const IPv4Header*>(packet + sizeof(EthernetHeader));

    size_t ip_header_len = ip->ihl * 4; // IHL is in 32-bit words convert to bytes (1 word = 32 bits)
    if (ip_header_len < 20 || header->caplen < sizeof(EthernetHeader) + ip_header_len) {
        std::cout << "Invalid IPv4 header length or truncated packet" << std::endl;
        return;
    }

    char src_str[INET_ADDRSTRLEN];   // INET_ADDRSLEN = 16
    char dst_str[INET_ADDRSTRLEN];
    // Convert source IP and dstination IP from hexadecimal bytes to strings
    inet_ntop(AF_INET, &ip->src_ip, src_str, sizeof(src_str));
    inet_ntop(AF_INET, &ip->dst_ip, dst_str, sizeof(dst_str));

    std::cout << "IPv4 Packet: " << src_str << " -> " << dst_str 
              << "  (Protocol: " << static_cast<int>(ip->protocol) 
              << ", ttl: " << static_cast<int>(ip->ttl) << ")" << std::endl;

    const u_char* l4 = packet + sizeof(EthernetHeader) + ip_header_len; // Layer 4 header
    size_t l4_caplen = header->caplen - sizeof(EthernetHeader) - ip_header_len;

    if (ip->protocol == 6) {   // TCP protocol
        if (l4_caplen < sizeof(TCPHeader)) {
            std::cout << "Truncated TCP header" << std::endl;
            return;
        }
        const TCPHeader* tcp = reinterpret_cast<const TCPHeader*>(l4);
        // Shift bits down by 4 to get the data offset then convert to bytes (1 word = 4 bytes)
        size_t tcp_header_len = (tcp->data_offset_reserved >> 4) * 4; 
        if (tcp_header_len < 20 || tcp_header_len > l4_caplen) {
            std::cout << "Bad TCP data offset" << std::endl;
            return;
        }

        update_flow(ntohl(ip->src_ip), ntohl(ip->dst_ip), ntohs(tcp->src_port), ntohs(tcp->dst_port), 6, header->len);

        bool is_syn = (tcp->flags & 0x02) && !(tcp->flags & 0x10); // SYN set, ACK not set
        if (is_syn) {
            check_port_scan(ntohl(ip->src_ip), ntohl(ip->dst_ip), ntohs(tcp->dst_port), src_str, dst_str);
        }

        std::cout << "  TCP " << src_str << ":" << ntohs(tcp->src_port)
                  << " -> " << dst_str << ":" << ntohs(tcp->dst_port)
                  << (tcp->flags & 0x02 ? " [SYN]" : "")
                  << (tcp->flags & 0x10 ? " [ACK]" : "")
                  << (tcp->flags & 0x01 ? " [FIN]" : "")
                  << (tcp->flags & 0x04 ? " [RST]" : "")
                  << std::endl;
    } else if (ip->protocol == 17) {  // UDP protocol
        if (l4_caplen < sizeof(UDPHeader)) {
            std::cout << "Truncated UDP header" << std::endl;
            return;
        }

        const UDPHeader* udp = reinterpret_cast<const UDPHeader*>(l4);

        update_flow(ntohl(ip->src_ip), ntohl(ip->dst_ip), ntohs(udp->src_port), ntohs(udp->dst_port), 17, header->len);
        
        std::cout << "  UDP " << src_str << ":" << ntohs(udp->src_port)
                  << " -> " << dst_str << ":" << ntohs(udp->dst_port) << std::endl;
    } else {
        std::cout << "Unknown Layer 4 protocol: " << static_cast<int>(ip->protocol) << std::endl;
    }

}

int main() {
    char errbuf[PCAP_ERRBUF_SIZE];

    // Open the network interface eth0 for packet capture
    pcap_t* handle = pcap_open_live("lo", 65535, 1, 1000, errbuf); 
    if (handle == nullptr) {
        std::cerr << "Error opening interface: " << errbuf << std::endl;
        return 1;
    }

    std::cout << "Capturing packets on eth0... (Ctrl+C to stop)" << std::endl;

    alert_file.open("alerts.jsonl", std::ios::app);
    if (!alert_file.is_open()) {
        std::cerr << "Error opening alerts.jsonl for writing" << std::endl;
        return 1;
    }

    pcap_loop(handle, -1, packet_handler, nullptr); // Call packet_handler until interrupted

    alert_file.close(); // Close the alert file after use

    print_flow_table(); // Print the flow table before exiting

    pcap_close(handle); // Close the handle after use

    return 0;
}