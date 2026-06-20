#!/usr/bin/env python3
"""
CodeAlpha Internship - Task 1: Basic Network Sniffer
Author: meerb2007
Description: Captures and analyzes network traffic packets using Scapy
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
import datetime


def packet_callback(packet):
    """Process and display each captured packet."""
    
    timestamp = datetime.datetime.now().strftime("%H:%M:%S")
    
    # Only process packets with an IP layer
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        # Determine protocol name
        if TCP in packet:
            proto_name = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            print(f"\n[{timestamp}] ---- TCP Packet ----")
            print(f"  Source      : {src_ip}:{src_port}")
            print(f"  Destination : {dst_ip}:{dst_port}")
            print(f"  Protocol    : {proto_name}")

        elif UDP in packet:
            proto_name = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            print(f"\n[{timestamp}] ---- UDP Packet ----")
            print(f"  Source      : {src_ip}:{src_port}")
            print(f"  Destination : {dst_ip}:{dst_port}")
            print(f"  Protocol    : {proto_name}")

        elif ICMP in packet:
            proto_name = "ICMP"
            print(f"\n[{timestamp}] ---- ICMP Packet ----")
            print(f"  Source      : {src_ip}")
            print(f"  Destination : {dst_ip}")
            print(f"  Protocol    : {proto_name}")

        else:
            print(f"\n[{timestamp}] ---- Other IP Packet ----")
            print(f"  Source      : {src_ip}")
            print(f"  Destination : {dst_ip}")
            print(f"  Protocol No : {protocol}")

        # Show payload if available
        if Raw in packet:
            payload = packet[Raw].load
            try:
                decoded = payload.decode('utf-8', errors='ignore')
                if decoded.strip():
                    print(f"  Payload     : {decoded[:100]}")  # Show first 100 chars
            except Exception:
                print(f"  Payload     : (binary data)")

        print("-" * 50)


def main():
    print("=" * 50)
    print("   CodeAlpha - Basic Network Sniffer")
    print("   Task 1 | Cyber Security Internship")
    print("=" * 50)
    print("\n[*] Starting packet capture... Press CTRL+C to stop.\n")

    try:
        # Capture 50 packets (remove count= to capture indefinitely)
        sniff(prn=packet_callback, store=False, count=50)
    except KeyboardInterrupt:
        print("\n\n[*] Capture stopped by user.")
    except PermissionError:
        print("\n[!] ERROR: Run this script as Administrator / sudo")
        print("    Windows: Right-click terminal → Run as Administrator")
        print("    Linux/Mac: sudo python3 network_sniffer.py")

    print("\n[*] Packet capture complete.")
    print("=" * 50)


if __name__ == "__main__":
    main()
