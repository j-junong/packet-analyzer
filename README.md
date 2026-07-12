# Packet Analyzer with Port-Scan Detection

A C++-based packet analyzer that parses Ethernet/IPv4/TCP/UDP packets from raw bytes
with bounds validation at each layer, tracks stateful flows by 5-tuple, and detects
SYN-based port scans over a sliding time window, emitting SIEM-ready JSON alerts.

## Example Output
```commandline
Original packet length = 105 bytes
00:15:5d:3b:bc:4b -> 00:15:5d:c7:65:af (105 bytes)
IPv4 Packet: 140.82.113.22 -> 172.21.155.15  (Protocol: 6, ttl: 39)
  TCP 140.82.113.22:443 -> 172.21.155.15:52322 [ACK]

Original packet length = 66 bytes
00:15:5d:c7:65:af -> 00:15:5d:3b:bc:4b (66 bytes)
IPv4 Packet: 172.21.155.15 -> 140.82.113.22  (Protocol: 6, ttl: 64)
  TCP 172.21.155.15:52322 -> 140.82.113.22:443 [ACK]
```

Alerts are exported to alerts.jsonl:
```json
{"detection_type":"port_scan","dst_ip":"127.0.0.1","evidence":{"distinct_ports_hit":15,"ports":[1,2,5,6,9,10,12,13,15,16,17,18,19,80,443],"window_seconds":10},"severity":"high","src_ip":"127.0.0.1","timestamp":"2026-07-12T07:43:02Z"}
```

## How To Run
Requires C++17+ and libpcap library. Packet capturing is privileged so sudo is required.

```commandline
sudo apt install libpcap-dev
make
sudo ./cap
```

## How It Works
A packet is captured from the network interface via `libpcap` and passed into a callback function.
It is parsed layer by layer (Layer 2, 3, 4), starting with:
- Ethernet (14 bytes, Source/Destination MAC)
- IPv4 (Variable length per the IHL field, Source/Destination IP, Protocol)
- TCP/UDP (Source/Destination ports, Flags)

Multi-byte fields are converted from network byte order to host byte order at the point of extraction,
so all internal logic operates in host order.

Each parsed packet updates a flow table keyed by the 5-tuple:
- Source IP
- Source Port
- Destination IP
- Destination Port
- Protocol

Packet and byte counts per flow are accumulated. The 5-tuple is what uniquely identifies a conversation, and by grouping it, it turns a stream of isolated packets into a model of who is talking to whom.

Packets with SYN set and ACK clear are passed to the port-scan detector. For each source/destination
pair, the detector records which destination ports have been contacted and when, evicting observations that are older than the configured window. 

When the number of distinct ports crosses the threshold, an alert is printed on the console and flushed to `alerts.jsonl`.

## Threat Model
### What It Detects
This tool detects network reconnaissance, specifically, the TCP SYN port scanning. Before an attacker can exploit a service, they must first discover it, so catching a scan means catching an attacker before they have done anything.

A scan is detectable when a single source contacts many different destination ports on the same target, with few packets per port. This is the reverse of normal traffic, where a client contacts one or two well-known ports and exchanges many packets with each.

The detection rule encodes exactly that asymmetry: 
one source → one destination → many distinct destination ports → within a short time window.

### Trust Posture
Packet contents are treated as untrusted, attacker-controlled input. Every layer's
header length is validated against the actual captured length before any field is read, and 
protocol-level length fields (IPv4 IHL, TCP data offset) are validated as correct before being
used to compute offsets into the buffer.

### Deployment Assumptions
The analyzer only sees traffic crossing the interface that it is bound to. It is blind to any packets that do not pass that point. It requires root privileges to capture and assumes an Ethernet link layer. 

## Limitations and Known Gaps
### SYN Only Detection
Analyzer does not detect FIN/NULL/Xmas scans, UDP scans, and connect() scans that complete handshakes

### The Threshold
Currently the window time is set to 10 seconds and the port scan threshold is set to 15. This is a
false negative/false positive tradeoff as a scanner pacing below that rate evades detection, and a legitimate client opening many connections could potentially lead to false positives.

### Unbounded Flow Table
The flow table can grow indefinitely so if an attacker sprays random source ports, it may exhaust
the detector's memory (A DoS attack against the detector).

### Wall-clock Time
Wall-clock time is used instead of packet timestamps which is correct for live capture but skews 
windows when replaying `.pcap` files.

### Link Layer Assumption
Assumes the Ethernet link layer (`DLT_EN10MB`). Other link types would require different offsets.

### IPv4 Only
IPv6 has yet to be implemented.

## Security Engineering Notes
### Bounds Check
Every layer has a bounds check for the header before performing actions on the packet to ensure that
a malformed packet does not crash or confuse the parser. Without it, a truncated frame would cause the program to read past the buffer which may give garbage output or a crash.

### Semantic Validation
Length checks prevent out-of-bounds reads. An attacker sending an IPv4 header with IHL = 3 (below the protocol minimum of 5) causes no out-of-bounds access at all, but it would make the parser compute the TCP header's offset as landing inside the IP header, parsing source-IP bytes as ports and flags and logging fabricated data with no error.

### `caplen` vs `len` 
Bounds are checked against what was actually captured (`caplen`). Checking against the size the packet claims to have (`len`) would mean using an attacker-supplied number as the limit for reading attacker-supplied data.

### Flush-On-Alert
Alerts are flushed to disk immediately because an alert that isn't persisted before the process dies 
is a security failure.

## Roadmap
- Implement more detections (ARP spoofing, DNS tunnelling)
- Capture packets from more network interfaces through CLI argument
- IPv6 support
- Severity-based filtering
- DoS mitigation by implementing LRU eviction on flow table