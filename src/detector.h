#ifndef DETECTOR_H
#define DETECTOR_H

#include <cstdint>
#include <map>
#include <ctime>
#include <tuple>

const size_t SCAN_PORT_THRESHOLD = 15; // Number of unique ports to trigger a scan alert
const time_t SCAN_WINDOW_SECONDS = 10; // Time window in seconds to consider for scanning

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

extern std::map<ScanKey, ScanTracker> scan_table; // Map to track potential scans

void check_port_scan(uint32_t src_ip, uint32_t dst_ip, uint16_t dst_port, const char* src_str, 
                    const char* dst_str);

#endif