#include "flow-tracker.h"
#include <iostream>
#include <arpa/inet.h>

std::map<FlowKey, FlowStats> flow_table; // Map to hold flow statistics

void update_flow(uint32_t src_ip, uint32_t dst_ip, uint16_t src_port, uint16_t dst_port,
                 uint8_t protocol, uint32_t packet_len) {
    FlowKey key;
    key.src_ip = src_ip;
    key.dst_ip = dst_ip;
    key.src_port = src_port;
    key.dst_port = dst_port;
    key.protocol = protocol;

    FlowStats& stats = flow_table[key];
    stats.packet_count++;
    stats.byte_count += packet_len;
}

void print_flow_table() {
    std::cout << "\n=== Flow Table (" << flow_table.size() << " flows) ===\n";
    for (const auto& [key, stats] : flow_table) {
        char src[INET_ADDRSTRLEN]; 
        char dst[INET_ADDRSTRLEN];
        uint32_t s = htonl(key.src_ip);
        uint32_t d = htonl(key.dst_ip);
        inet_ntop(AF_INET, &s, src, sizeof(src));
        inet_ntop(AF_INET, &d, dst, sizeof(dst));
        std::cout << src << ":" << key.src_port << " -> "
                  << dst << ":" << key.dst_port
                  << "  Protocol: " << static_cast<int>(key.protocol)
                  << "  Packets: " << stats.packet_count
                  << "  Bytes: " << stats.byte_count << "\n";
    }
}