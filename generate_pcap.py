#!/usr/bin/env python3
"""
Network traffic PCAP generator for analysis
"""

from scapy.all import IP, TCP, UDP, DNS, DNSQR, wrpcap
import random
from datetime import datetime, timedelta

def generate_sample_pcap(filename='sample.pcap', num_packets=1000):
    """
    Generate synthetic network packets in PCAP format
    
    Args:
        filename: output file name
        num_packets: number of packets to generate
    """
    
    print(f"Generating {num_packets} packets...")
    
    # IP addresses
    local_ips = [f'192.168.1.{i}' for i in range(1, 21)]
    external_ips = [f'8.8.{i}.{j}' for i in range(1, 5) for j in range(1, 6)]
    
    packets = []
    base_time = datetime.now()
    
    print("Creating packets...")
    
    for i in range(num_packets):
        if (i + 1) % 200 == 0:
            print(f"   ...processed {i + 1}/{num_packets}")
        
        # Select random IPs (some more active)
        if random.random() < 0.6:
            src_ip = random.choice(local_ips[:5])
        else:
            src_ip = random.choice(local_ips)
        
        dst_ip = random.choice(external_ips)
        
        # Select protocol
        protocol_choice = random.random()
        if protocol_choice < 0.35:
            # HTTP/HTTPS
            port = random.choice([80, 443])
            pkt = IP(src=src_ip, dst=dst_ip) / TCP(dport=port, flags="S")
            
        elif protocol_choice < 0.55:
            # DNS
            pkt = IP(src=src_ip, dst=dst_ip) / UDP(sport=random.randint(1024, 65535), dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
            
        elif protocol_choice < 0.75:
            # SSH
            pkt = IP(src=src_ip, dst=dst_ip) / TCP(dport=22, flags="S")
            
        else:
            # Generic UDP
            pkt = IP(src=src_ip, dst=dst_ip) / UDP(sport=random.randint(1024, 65535), dport=random.randint(1024, 65535))
        
        pkt.time = (base_time + timedelta(seconds=i)).timestamp()
        packets.append(pkt)
    
    # Save to PCAP
    print(f"Saving to {filename}...")
    wrpcap(filename, packets)
    print(f"Done! Created file: {filename} ({len(packets)} packets)")
    print(f"  File size: {__import__('os').path.getsize(filename) / 1024:.1f} KB")

if __name__ == '__main__':
    import os
    
    current_dir = os.path.dirname(os.path.abspath(__file__))
    data_dir = os.path.join(os.path.dirname(current_dir), 'data')
    
    os.makedirs(data_dir, exist_ok=True)
    
    pcap_file = os.path.join(data_dir, 'sample.pcap')
    generate_sample_pcap(pcap_file, num_packets=1000)
    
    print(f"\nFile location: {pcap_file}")
