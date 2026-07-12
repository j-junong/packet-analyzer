#include "alert.h"
#include "detector.h"
#include "json.hpp"
#include <fstream>
#include <iostream>
#include <ctime>

using json = nlohmann::json;

static std::ofstream alert_file;

std::string iso8601_now() {
    time_t now = time(nullptr);
    char buf[32];
    struct tm tm_utc;
    gmtime_r(&now, &tm_utc);
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    return std::string(buf);
}

void open_alert_file(const char* path) {
    alert_file.open(path, std::ios::app);
    if (!alert_file.is_open()) {
        std::cerr << "Error opening alerts.jsonl: " << path << std::endl;
    }
}

void close_alert_file() {
    if (alert_file.is_open()) {
        alert_file.close();
    }
}

void write_alert(const char* src_str, const char* dst_str, const std::vector<uint16_t>& ports_hit) {
    json alert;
    alert["timestamp"]      = iso8601_now();
    alert["detection_type"] = "port_scan";
    alert["severity"]       = "high";
    alert["src_ip"]         = src_str;
    alert["dst_ip"]         = dst_str;
    alert["evidence"] = {
        {"distinct_ports_hit", ports_hit.size()},
        {"window_seconds",     SCAN_WINDOW_SECONDS},
        {"ports",              ports_hit}
    };

    alert_file << alert.dump() << std::endl; // Write the JSON alert to the file
    alert_file.flush(); 
}
