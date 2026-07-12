#ifndef ALERT_H
#define ALERT_H

#include <cstdint>
#include <vector>
#include <string>

std::string iso8601_now();
void open_alert_file(const char* path);
void close_alert_file();
void write_alert(const char* src_str, const char* dst_str, const std::vector<uint16_t>& ports_hit);

#endif