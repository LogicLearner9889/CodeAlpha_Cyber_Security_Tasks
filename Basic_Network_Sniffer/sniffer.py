#!/usr/bin/env python3
"""Basic network sniffer built on Scapy.

Capture only on networks you own or have permission to monitor.
"""
import argparse
import logging
import os
import sys
from collections import Counter
from datetime import datetime

try:
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    from scapy.all import (ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, IPv6,
                           Raw, get_if_list, sniff)
    from scapy.error import Scapy_Exception
    from scapy.utils import PcapWriter
except ImportError:
    sys.exit("Error: Scapy is not installed. Run: pip install scapy")
except OSError as exc:
    sys.exit(f"Error: Scapy could not initialise: {exc}")


def positive_int(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a whole number")
    if value <= 0:
        raise argparse.ArgumentTypeError("value must be greater than 0")
    return value


def printable(data, limit):
    """Make bytes safe to print (blocks terminal escape sequences)."""
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])
    return text + ("..." if len(data) > limit else "")


class Sniffer:
    def __init__(self, payload_limit=64, verbose=False, writer=None):
        self.payload_limit = payload_limit
        self.verbose = verbose
        self.writer = writer
        self.total = 0
        self.errors = 0
        self.protocols = Counter()
        self.sources = Counter()

    def analyze(self, pkt):
        """Return (protocol, source, destination, details) for a packet."""
        if ARP in pkt:
            arp = pkt[ARP]
            kind = {1: "request", 2: "reply"}.get(arp.op, f"op={arp.op}")
            return "ARP", arp.psrc, arp.pdst, f"{kind}, sender MAC {arp.hwsrc}"

        if IP in pkt:
            ip = pkt[IP]
            src, dst, info = ip.src, ip.dst, f"TTL={ip.ttl}"
        elif IPv6 in pkt:
            ip = pkt[IPv6]
            src, dst, info = ip.src, ip.dst, f"HopLimit={ip.hlim}"
        else:
            src = pkt[Ether].src if Ether in pkt else "?"
            dst = pkt[Ether].dst if Ether in pkt else "?"
            return "OTHER", src, dst, pkt.summary()

        if TCP in pkt:
            tcp = pkt[TCP]
            proto = "TCP"
            info += (f", ports {tcp.sport} -> {tcp.dport}, flags={tcp.flags}, "
                     f"seq={tcp.seq}, ack={tcp.ack}")
        elif UDP in pkt:
            udp = pkt[UDP]
            proto = "UDP"
            info += f", ports {udp.sport} -> {udp.dport}"
        elif ICMP in pkt:
            proto = "ICMP"
            info += f", type={pkt[ICMP].type}, code={pkt[ICMP].code}"
        elif IPv6 in pkt and pkt[IPv6].nh == 58:
            proto = "ICMPv6"
        else:
            number = pkt[IP].proto if IP in pkt else pkt[IPv6].nh
            proto = f"IP-{number}"

        if DNS in pkt and DNSQR in pkt:
            name = pkt[DNS].qd[0].qname
            kind = "response" if pkt[DNS].qr else "query"
            proto = "DNS"
            info += f", {kind}: {printable(name, 100)}"

        return proto, src, dst, info

    def handle(self, pkt):
        """Process one packet. A bad packet must never stop the capture."""
        self.total += 1

        if self.writer:
            try:
                self.writer.write(pkt)
            except (OSError, Scapy_Exception) as exc:
                print(f"[!] Saving stopped: {exc}", file=sys.stderr)
                self.close()

        try:
            proto, src, dst, info = self.analyze(pkt)
            self.protocols[proto] += 1
            self.sources[src] += 1

            stamp = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3]
            print(f"\n#{self.total} [{stamp}] {proto}  {src} -> {dst}  ({len(pkt)} bytes)")
            print(f"    {info}")

            if self.payload_limit and Raw in pkt:
                data = bytes(pkt[Raw].load)
                print(f"    Payload ({len(data)} bytes): "
                      f"{printable(data, self.payload_limit)}")
                print(f"    Hex: {data[:16].hex(' ')}")

            if self.verbose:
                pkt.show()
        except BrokenPipeError:
            raise
        except Exception as exc:  # malformed packets can fail in many ways
            self.errors += 1
            print(f"[!] Could not parse packet #{self.total}: "
                  f"{type(exc).__name__}: {exc}", file=sys.stderr)

    def close(self):
        if self.writer:
            try:
                self.writer.close()
            except (OSError, Scapy_Exception) as exc:
                print(f"[!] Could not close capture file: {exc}", file=sys.stderr)
            self.writer = None

    def summary(self):
        print("\n" + "=" * 50)
        print(f"Packets: {self.total}   Parse errors: {self.errors}")
        if self.protocols:
            print("Protocols:")
            for name, count in self.protocols.most_common():
                print(f"  {name:<8} {count}")
            print("Top sources:")
            for address, count in self.sources.most_common(5):
                print(f"  {address:<40} {count}")


def parse_args():
    p = argparse.ArgumentParser(description="Basic network sniffer")
    p.add_argument("-i", "--interface", help="interface to capture on")
    p.add_argument("-c", "--count", type=positive_int, help="stop after N packets")
    p.add_argument("-t", "--timeout", type=positive_int, help="stop after N seconds")
    p.add_argument("-f", "--filter", help="BPF filter, e.g. 'tcp port 80'")
    p.add_argument("-p", "--payload", type=int, default=64,
                   help="payload characters to show (0 hides it)")
    p.add_argument("-r", "--read", help="analyze an existing .pcap file")
    p.add_argument("-w", "--write", help="save packets to a new .pcap file")
    p.add_argument("-v", "--verbose", action="store_true", help="show every layer")
    p.add_argument("-l", "--list", action="store_true", help="list interfaces")
    args = p.parse_args()
    if args.payload < 0:
        p.error("--payload cannot be negative")
    if args.read and args.interface:
        p.error("use either --read or --interface, not both")
    return args


def main():
    args = parse_args()

    if args.list:
        try:
            print("\n".join(get_if_list()))
            return 0
        except (OSError, Scapy_Exception) as exc:
            print(f"Error: cannot list interfaces: {exc}", file=sys.stderr)
            return 1

    if args.read and not os.path.isfile(args.read):
        print(f"Error: file not found: {args.read}", file=sys.stderr)
        return 1

    writer = None
    if args.write:
        if os.path.exists(args.write):
            print(f"Error: {args.write} already exists; choose another name.",
                  file=sys.stderr)
            return 1
        try:
            writer = PcapWriter(args.write, sync=True)
        except OSError as exc:
            print(f"Error: cannot create {args.write}: {exc}", file=sys.stderr)
            return 1

    sniffer = Sniffer(args.payload, args.verbose, writer)
    options = {"prn": sniffer.handle, "store": False}
    for key, value in (("iface", args.interface), ("filter", args.filter),
                       ("count", args.count), ("timeout", args.timeout),
                       ("offline", args.read)):
        if value is not None:
            options[key] = value

    print("Analyzing file..." if args.read else "Capturing... press Ctrl+C to stop.")
    status = 0
    try:
        sniff(**options)
    except KeyboardInterrupt:
        print("\nStopped by user.")
    except BrokenPipeError:
        return 1
    except PermissionError:
        print("Error: permission denied. Use sudo (Linux/macOS) or an "
              "Administrator terminal (Windows).", file=sys.stderr)
        status = 1
    except (OSError, ValueError, Scapy_Exception) as exc:
        print(f"Error: {exc}\nCheck the interface (-l), filter syntax, and that "
              "Npcap (Windows) or tcpdump/libpcap (for filters) is installed.",
              file=sys.stderr)
        status = 1
    except Exception as exc:
        print(f"Unexpected error: {type(exc).__name__}: {exc}", file=sys.stderr)
        status = 1
    finally:
        sniffer.close()

    sniffer.summary()
    return status


if __name__ == "__main__":
    sys.exit(main())
