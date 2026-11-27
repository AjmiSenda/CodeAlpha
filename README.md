# CodeAlphab python-sniffer
# Basic Network Sniffer

A command-line packet sniffer written in Python with [Scapy](https://scapy.net/).
It captures live network traffic and breaks each packet down layer by layer, so you
can see how data flows through the network and how common protocols work.

## Features
- Live capture with interface selection, packet count and BPF filters
- Layer-by-layer dissection: Ethernet, IPv4/IPv6, TCP, UDP, ICMP, ARP
- Application-level detection of DNS queries/answers and HTTP request lines
- Source/destination MAC, IP and port (with well-known port names)
- TCP flags, sequence/ack numbers, TTL, ICMP types
- Payload display in hex + ASCII
- Protocol statistics summary
- Save captures to `.pcap` and re-analyze them offline

## Usage
    pip install scapy
    sudo python3 sniffer.py -i wlp60s0 -c 20
    sudo python3 sniffer.py -f "tcp port 80" -w capture.pcap
    python3 sniffer.py -r capture.pcap

## Disclaimer
For educational use only. Capture traffic only on networks you own or are
authorized to analyze.
