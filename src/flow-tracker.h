#ifndef FLOW_TRACKER_H
#define FLOW_TRACKER_H

#include <cstdint>
#include <map>
#include <tuple>

struct FlowKey {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;

    // Overload the equality operator for FlowKey for sorting in std::map
    bool operator<(const FlowKey& other) const {
        return std::tie(src_ip, dst_ip, src_port, dst_port, protocol) <
               std::tie(other.src_ip, other.dst_ip, other.src_port, other.dst_port, other.protocol);
    }
};

struct FlowStats {
    uint64_t packet_count = 0;  // Number of packets seen
    uint64_t byte_count = 0;    // Total bytes seen
};

extern std::map<FlowKey, FlowStats> flow_table; // Map to hold flow statistics

void update_flow(uint32_t src_ip, uint32_t dst_ip, uint16_t src_port, uint16_t dst_port,
                 uint8_t protocol, uint32_t packet_len);
void print_flow_table();

#endif

