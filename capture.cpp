#include <iostream>
#include <pcap.h>
#include <cstdint>
#include <cstdio>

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
}

int main() {
    char errbuf[PCAP_ERRBUF_SIZE];

    // Open the network interface eth0 for packet capture
    pcap_t* handle = pcap_open_live("eth0", 65535, 1, 1000, errbuf); 
    if (handle == nullptr) {
        std::cerr << "Error opening interface: " << errbuf << std::endl;
        return 1;
    }

    std::cout << "Capturing packets on eth0... (Ctrl+C to stop)" << std::endl;
    pcap_loop(handle, 10, packet_handler, nullptr); // Call packet_handler until 10 packets
    pcap_close(handle); // Close the handle after use

    return 0;
}