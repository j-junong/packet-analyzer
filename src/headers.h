#ifndef HEADERS_H
#define HEADERS_H

#include <cstdint>

struct EthernetHeader {
    uint8_t dest_mac[6];
    uint8_t src_mac[6];
    uint16_t ethertype;
} __attribute__((packed)); // Ensure no padding is added by the compiler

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


#endif