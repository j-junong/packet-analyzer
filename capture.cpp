#include <iostream>
#include <pcap.h>
#include <cstdint>
#include <cstdio>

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