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

std::ofstream alert_file;

using json = nlohmann::json;

struct ScanKey {
    uint32_t src_ip;
    uint32_t dest_ip;

    bool operator<(const ScanKey& other) const {
        return std::tie(src_ip, dest_ip) < std::tie(other.src_ip, other.dest_ip);
    }
};

struct ScanTracker {
    std::map<uint16_t, time_t> ports_seen; // Map of destination ports to the last time they were seen
    bool alerted = false; // Flag to indicate if this source-destination pair has been alerted
};

std::map<ScanKey, ScanTracker> scan_table; // Map to track potential scans

struct FlowStats {
    uint64_t packet_count = 0;  // Number of packets seen
    uint64_t byte_count = 0;    // Total bytes seen
};

struct FlowKey {
    uint32_t src_ip;
    uint32_t dest_ip;
    uint16_t src_port;
    uint16_t dest_port;
    uint8_t protocol;

    // Overload the equality operator for FlowKey for sorting in std::map
    bool operator<(const FlowKey& other) const {
        return std::tie(src_ip, dest_ip, src_port, dest_port, protocol) <
               std::tie(other.src_ip, other.dest_ip, other.src_port, other.dest_port, other.protocol);
    }
};

std::map<FlowKey, FlowStats> flow_table; // Map to hold flow statistics

struct TCPHeader {
    uint16_t src_port;
    uint16_t dest_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  data_offset_reserved;   // Upper 4 bits is data offset, lower 4 bits is reserved
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent;
} __attribute__((packed));

struct UDPHeader {
    uint16_t src_port;
    uint16_t dest_port;
    uint16_t length;
    uint16_t checksum;
} __attribute__((packed));

struct IPv4Header {
    uint8_t  ihl : 4;        // Internet Header Length (4 bits)
    uint8_t  version : 4;    // Version (4 bits)
    uint8_t  tos;            // Type of Service
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t  ttl;            // Time to Live
    uint8_t  protocol;       
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dest_ip;
} __attribute__((packed));

struct EthernetHeader {
    uint8_t dest_mac[6];
    uint8_t src_mac[6];
    uint16_t ethertype;
} __attribute__((packed)); // Ensure no padding is added by the compiler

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

void write_alert(const char* src_str, const char* dest_str, const std::vector<uint16_t>& ports_hit) {
    json alert;
    alert["timestamp"]      = iso8601_now();
    alert["detection_type"] = "port_scan";
    alert["severity"]       = "high";
    alert["src_ip"]         = src_str;
    alert["dest_ip"]        = dest_str;
    alert["evidence"] = {
        {"distinct_ports_hit", ports_hit.size()},
        {"window_seconds",     SCAN_WINDOW_SECONDS},
        {"ports",              ports_hit}
    };

    alert_file << alert.dump() << std::endl; // Write the JSON alert to the file
    alert_file.flush(); 
}

void check_port_scan(uint32_t src_ip, uint32_t dest_ip, uint16_t dest_port, const char* src_str, const char* dest_str) {
    ScanKey key{src_ip, dest_ip};
    ScanTracker& tracker = scan_table[key];

    time_t now = time(nullptr);
    tracker.ports_seen[dest_port] = now;  // Record the time this port was seen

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

        std::cout << "\n[ALERT] Port scan detected: " << src_str << " -> " << dest_str 
                  << " hit " << ports_hit.size() << " distinct ports\n" << std::endl;

        write_alert(src_str, dest_str, ports_hit);
        tracker.alerted = true; // Mark this source-destination pair as alerted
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
    print_mac(eth->dest_mac);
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
    char dest_str[INET_ADDRSTRLEN];
    // Convert source IP and destination IP from hexadecimal bytes to strings
    inet_ntop(AF_INET, &ip->src_ip, src_str, sizeof(src_str));
    inet_ntop(AF_INET, &ip->dest_ip, dest_str, sizeof(dest_str));

    std::cout << "IPv4 Packet: " << src_str << " -> " << dest_str 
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

        FlowKey key;
        key.src_ip = ntohl(ip->src_ip);
        key.dest_ip = ntohl(ip->dest_ip);
        key.src_port = ntohs(tcp->src_port);
        key.dest_port = ntohs(tcp->dest_port);
        key.protocol = 6;

        FlowStats& stats = flow_table[key];
        stats.packet_count++;
        stats.byte_count += header->len;

        bool is_syn = (tcp->flags & 0x02) && !(tcp->flags & 0x10); // SYN set, ACK not set
        if (is_syn) {
            check_port_scan(ntohl(ip->src_ip), ntohl(ip->dest_ip), ntohs(tcp->dest_port), src_str, dest_str);
        }

        std::cout << "  TCP " << src_str << ":" << ntohs(tcp->src_port)
                  << " -> " << dest_str << ":" << ntohs(tcp->dest_port)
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

        FlowKey key;
        key.src_ip = ntohl(ip->src_ip);
        key.dest_ip = ntohl(ip->dest_ip);
        key.src_port = ntohs(udp->src_port);
        key.dest_port = ntohs(udp->dest_port);
        key.protocol = 17;

        FlowStats& stats = flow_table[key];
        stats.packet_count++;
        stats.byte_count += header->len;
        
        std::cout << "  UDP " << src_str << ":" << ntohs(udp->src_port)
                  << " -> " << dest_str << ":" << ntohs(udp->dest_port) << std::endl;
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

    std::cout << "\n=== Flow Table (" << flow_table.size() << " flows) ===" << std::endl;
    for (const auto& [key, stats] : flow_table) {
        char src[INET_ADDRSTRLEN];
        char dst[INET_ADDRSTRLEN];
        uint32_t s = htonl(key.src_ip);
        uint32_t d = htonl(key.dest_ip);
        inet_ntop(AF_INET, &s, src, sizeof(src));
        inet_ntop(AF_INET, &d, dst, sizeof(dst));
        std::cout << src << ":" << key.src_port << " -> "
                  << dst << ":" << key.dest_port
                  << " Protocol: " << static_cast<int>(key.protocol)
                  << " Packets: " << stats.packet_count
                  << " Bytes: " << stats.byte_count << std::endl;
    }

    pcap_close(handle); // Close the handle after use

    return 0;
}