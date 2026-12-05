#!/usr/bin/env python3
"""
IP Layer (L3) Fragmentation Bypass Tester
-----------------------------------------
Purpose: Fragment the TLS ClientHello at the IP layer (tiny fragments)
         to bypass WAFs that do not properly reassemble IP fragments.
Authorized testing only! (Requires sudo/root)
"""

import sys
import time
import random
import argparse
from scapy.all import IP, TCP, Raw, fragment, sr1, send, conf

# Suppress Scapy warnings
conf.verb = 0

def build_handshake(sni_len):
    """Builds the raw TLS Handshake (ClientHello)."""
    # Note: For real bypass, use a valid SNI. We use large size for testing.
    sni_bytes = b"a" * sni_len
    
    # Minimal valid TLS 1.3 ClientHello structure (simplified)
    hello_body = (
        b"\x03\x03" +                         # Version TLS 1.2
        b"\x00" * 32 +                        # Random
        b"\x00" +                             # Session ID len
        b"\x00\x06\x13\x01\x13\x02\x13\x03" + # Ciphers
        b"\x01\x00" +                         # Compression
        b"\x00\x05" + b"\xff\x01\x00\x01\x00" # Extensions (dummy)
    )
    # Handshake Header
    handshake = b"\x01" + len(hello_body).to_bytes(3, "big") + hello_body
    # Record Header
    record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
    return record

def test_ip_fragmentation(target, port, payload_size, frag_size, src_port=56726):
    print(f"[*] Target: {target}:{port}")
    print(f"[*] Payload Size: {payload_size} bytes")
    print(f"[*] IP Fragment Size: {frag_size} bytes\n")

    # 1. TCP 3-Way Handshake (Manual via Scapy)
    print("[*] Initiating TCP 3-way handshake...")
    ip_layer = IP(dst=target)
    tcp_layer = TCP(sport=src_port, dport=port, flags="S", seq=1000)
    
    syn_pkt = ip_layer / tcp_layer
    syn_ack = sr1(syn_pkt, timeout=3)
    
    if syn_ack and syn_ack.haslayer(TCP) and syn_ack[TCP].flags == "SA":
        print(f"[+] Received SYN-ACK (Seq: {syn_ack[TCP].seq}, Ack: {syn_ack[TCP].ack})")
        server_seq = syn_ack[TCP].seq
        my_seq = syn_ack[TCP].ack
    else:
        print("[!] TCP Handshake failed (No SYN-ACK). Target might be down or blocking.")
        return

    # 2. Send ACK
    ack_pkt = IP(dst=target) / TCP(sport=src_port, dport=port, flags="A", seq=my_seq, ack=server_seq + 1)
    send(ack_pkt)
    print("[+] TCP Connection Established (ACK sent)")

    # 3. Create the Payload
    payload = build_handshake(payload_size)
    print(f"[+] Built payload: {len(payload)} bytes")

    # 4. Create the Full TCP Packet
    data_pkt = (
        IP(dst=target) / 
        TCP(sport=src_port, dport=port, flags="PA", seq=my_seq, ack=server_seq + 1) / 
        Raw(load=payload)
    )

    # 5. Fragment at IP Layer (L3)
    # frag_size must be a multiple of 8
    if frag_size % 8 != 0:
        frag_size = (frag_size // 8) * 8
        if frag_size == 0: frag_size = 8
        print(f"[!] Adjusted fragment size to {frag_size} (must be multiple of 8)")

    fragments = fragment(data_pkt, fragsize=frag_size)
    print(f"[+] Packet split into {len(fragments)} IP fragments.")

    # 6. Send Fragments
    print("[*] Sending IP fragments...")
    for i, frag in enumerate(fragments):
        # Sending them rapidly
        send(frag, verbose=False)
        # Optional: time.sleep(0.01) to send them slower
    print("[+] All fragments sent.")

    # 7. Read Response
    print("\n[*] Waiting for response (ServerHello or RST)...")
    # Sniff for response
    from scapy.all import sniff
    responses = sniff(filter=f"tcp and src host {target} and src port {port}", timeout=5, count=5)
    
    if not responses:
        print("[!] Result: NO_RESPONSE (WAF or server dropped the fragments)")
    else:
        for pkt in responses:
            if pkt.haslayer(TCP):
                flags = pkt[TCP].flags
                if flags & 0x04: # RST
                    print("[!] Result: TCP_RST (WAF actively blocked the fragmented packet)")
                elif flags & 0x12 == 0x12: # SYN-ACK
                    print("[?] Received another SYN-ACK (Odd behavior)")
                elif flags & 0x10: # ACK/PSH
                    print("[+] Result: ACK/Data received (Fragmentation Bypass Worked!)")
            if pkt.haslayer(Raw):
                data = pkt[Raw].load
                if data[0] == 0x16:
                    print("[+] Result: TLS_HANDSHAKE (ServerHello received! Bypass successful!)")
                elif data[0] == 0x15:
                    print(f"[!] Result: TLS_ALERT (Server rejected the payload: level={data[5]}, desc={data[6]})")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("-t", "--target", required=True, help="Target IP")
    ap.add_argument("-p", "--port", type=int, default=443)
    ap.add_argument("-s", "--size", type=int, default=5000, help="Total payload size (e.g. 5000)")
    ap.add_argument("-f", "--frag", type=int, default=8, help="IP fragment size in bytes (multiple of 8)")
    
    args = ap.parse_args()
    
    print("""
╔══════════════════════════════════════════════════════════════╗
║  IP Fragmentation Tester — Requires sudo (Raw Sockets)       ║
╚══════════════════════════════════════════════════════════════╝
""")
    test_ip_fragmentation(args.target, args.port, args.size, args.frag)
