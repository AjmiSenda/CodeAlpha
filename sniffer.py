#!/usr/bin/env python3
"""
Basic Network Sniffer (scapy)
=============================
Captures packets, dissects each layer, and prints: timestamp, source/destination
(MAC, IP, ports), protocol, flags, and payload (hex + ASCII).

Usage (needs root/Administrator privileges to capture):
    sudo python3 sniffer.py                       # sniff on default interface
    sudo python3 sniffer.py -i eth0 -c 20         # 20 packets on eth0
    sudo python3 sniffer.py -f "tcp port 80"      # BPF capture filter
    sudo python3 sniffer.py -w capture.pcap       # also save to a pcap file
    python3 sniffer.py -r capture.pcap            # analyze an existing pcap (no root)
    sudo python3 sniffer.py --no-payload          # headers only

Only capture traffic on networks you own or are authorized to analyze.
"""

import argparse
import sys
from collections import Counter
from datetime import datetime

try:
    from scapy.all import (
        sniff, wrpcap, rdpcap, conf,
        Ether, ARP, IP, IPv6, TCP, UDP, ICMP, DNS, Raw,
    )
except ImportError:
    sys.exit("scapy is required:  pip install scapy")

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 2: "IGMP", 41: "IPv6", 47: "GRE", 50: "ESP", 89: "OSPF"}
WELL_KNOWN_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-alt",
}

stats = Counter()
captured = []          # kept only if we need to save a pcap
PAYLOAD_LIMIT = 64     # bytes of payload to display


def port_label(port):
    name = WELL_KNOWN_PORTS.get(port)
    return f"{port} ({name})" if name else str(port)


def hexdump(data: bytes, limit: int = PAYLOAD_LIMIT) -> str:
    """Classic hex + ASCII dump, 16 bytes per line."""
    shown = data[:limit]
    lines = []
    for i in range(0, len(shown), 16):
        chunk = shown[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"      {i:04x}  {hex_part}  |{ascii_part}|")
    if len(data) > limit:
        lines.append(f"      ... ({len(data) - limit} more bytes)")
    return "\n".join(lines)


def tcp_flags(pkt) -> str:
    names = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR"}
    return ",".join(names[f] for f in str(pkt[TCP].flags) if f in names) or "-"


def process_packet(pkt, show_payload=True, save=False):
    stats["total"] += 1
    if save:
        captured.append(pkt)

    ts = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3]
    out = [f"\n[{stats['total']:>4}] {ts}  length={len(pkt)} bytes"]

    # ---- Layer 2: Ethernet ----
    if pkt.haslayer(Ether):
        e = pkt[Ether]
        out.append(f"  Ethernet : {e.src} -> {e.dst}  (type 0x{e.type:04x})")

    # ---- ARP ----
    if pkt.haslayer(ARP):
        a = pkt[ARP]
        op = "request (who-has)" if a.op == 1 else "reply (is-at)" if a.op == 2 else str(a.op)
        stats["ARP"] += 1
        out.append(f"  ARP      : {op}  {a.psrc} ({a.hwsrc}) -> {a.pdst} ({a.hwdst})")
        print("\n".join(out))
        return

    # ---- Layer 3: IP ----
    if pkt.haslayer(IP):
        ip = pkt[IP]
        proto = PROTO_NAMES.get(ip.proto, f"proto-{ip.proto}")
        out.append(f"  IPv4     : {ip.src} -> {ip.dst}  protocol={proto}  ttl={ip.ttl}  id={ip.id}")
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        proto = PROTO_NAMES.get(ip6.nh, f"nh-{ip6.nh}")
        out.append(f"  IPv6     : {ip6.src} -> {ip6.dst}  next-header={proto}  hlim={ip6.hlim}")
    else:
        stats["other"] += 1
        out.append(f"  Other    : {pkt.summary()}")
        print("\n".join(out))
        return

    # ---- Layer 4 ----
    payload = b""
    if pkt.haslayer(TCP):
        t = pkt[TCP]
        stats["TCP"] += 1
        out.append(f"  TCP      : {port_label(t.sport)} -> {port_label(t.dport)}  "
                   f"flags=[{tcp_flags(pkt)}]  seq={t.seq}  ack={t.ack}  win={t.window}")
        payload = bytes(t.payload)
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        stats["UDP"] += 1
        out.append(f"  UDP      : {port_label(u.sport)} -> {port_label(u.dport)}  len={u.len}")
        payload = bytes(u.payload)
    elif pkt.haslayer(ICMP):
        ic = pkt[ICMP]
        kinds = {0: "echo-reply", 3: "dest-unreachable", 8: "echo-request", 11: "time-exceeded"}
        stats["ICMP"] += 1
        out.append(f"  ICMP     : type={ic.type} ({kinds.get(ic.type, '?')})  code={ic.code}")
        payload = bytes(ic.payload)
    else:
        stats["other"] += 1

    # ---- Application layer ----
    if pkt.haslayer(DNS):
        d = pkt[DNS]
        stats["DNS"] += 1
        if d.qr == 0 and d.qd:
            out.append(f"  DNS      : query for {d.qd.qname.decode(errors='replace')}")
        elif d.qr == 1:
            answers = []
            for i in range(d.ancount):
                try:
                    rr = d.an[i]
                    answers.append(str(rr.rdata))
                except Exception:
                    break
            out.append(f"  DNS      : response  answers={', '.join(answers) or 'none'}")
    elif payload.startswith((b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"HTTP/")):
        stats["HTTP"] += 1
        first_line = payload.split(b"\r\n", 1)[0].decode(errors="replace")
        out.append(f"  HTTP     : {first_line}")

    # ---- Payload ----
    if show_payload and payload and not pkt.haslayer(DNS):
        out.append(f"  Payload  : {len(payload)} bytes")
        out.append(hexdump(payload))

    print("\n".join(out))


def print_summary():
    print("\n" + "=" * 50)
    print("Capture summary")
    print("=" * 50)
    print(f"  Total packets : {stats['total']}")
    for key in ("TCP", "UDP", "ICMP", "ARP", "DNS", "HTTP", "other"):
        if stats[key]:
            print(f"  {key:<14}: {stats[key]}")


def main():
    p = argparse.ArgumentParser(description="Basic network sniffer built with scapy")
    p.add_argument("-i", "--iface", help="interface to sniff on (default: scapy's default)")
    p.add_argument("-c", "--count", type=int, default=0, help="number of packets (0 = until Ctrl+C)")
    p.add_argument("-f", "--filter", default=None, help='BPF filter, e.g. "tcp port 80"')
    p.add_argument("-w", "--write", metavar="FILE", help="save captured packets to a .pcap file")
    p.add_argument("-r", "--read", metavar="FILE", help="read packets from a .pcap file instead of sniffing")
    p.add_argument("--no-payload", action="store_true", help="do not display payload bytes")
    args = p.parse_args()

    handler = lambda pkt: process_packet(pkt, show_payload=not args.no_payload, save=bool(args.write))

    try:
        if args.read:
            print(f"[*] Reading {args.read}")
            for pkt in rdpcap(args.read):
                handler(pkt)
        else:
            iface = args.iface or conf.iface
            print(f"[*] Sniffing on {iface}  filter={args.filter or 'none'}  (Ctrl+C to stop)")
            sniff(iface=args.iface, filter=args.filter, prn=handler, store=False, count=args.count)
    except PermissionError:
        sys.exit("[!] Permission denied: run with sudo / as Administrator.")
    except KeyboardInterrupt:
        print("\n[*] Stopped by user.")
    except OSError as err:
        sys.exit(f"[!] Capture error: {err}")

    print_summary()
    if args.write and captured:
        wrpcap(args.write, captured)
        print(f"[*] Saved {len(captured)} packets to {args.write}")


if __name__ == "__main__":
    main()
