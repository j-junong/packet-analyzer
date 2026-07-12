#include "detector.h"
#include "alert.h"
#include <iostream>
#include <vector>

std::map<ScanKey, ScanTracker> scan_table;

void check_port_scan(uint32_t src_ip, uint32_t dst_ip, uint16_t dst_port, const char* src_str, 
                    const char* dst_str) {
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