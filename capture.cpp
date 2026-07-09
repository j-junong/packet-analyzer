#include <iostream>
#include <pcap.h>

// Callback function to handle captured packets (Signature fixed by libpcap)
void packet_handler(u_char* user, const struct pcap_pkthdr* header, const u_char* packet) {
    std::cout << "Packet captured: Length = " << header->len << " bytes" << std::endl;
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