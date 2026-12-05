#!/usr/bin/env python3
"""
TLS ClientHello Padding Bypass Tester
--------------------------------------
Purpose: Keep SNI small/valid (e.g., example.com) but inflate the
         ClientHello to >16KB using the TLS Padding Extension (Type 21).
         This tests if the WAF is blocking based on SNI length or total length.
"""

import socket
import struct
import os
import time
import argparse
import sys

def build_padded_clienthello(sni_str, target_size, use_tls13=True):
    """Builds a ClientHello and pads it to reach target_size."""
    sni_bytes = sni_str.encode()
    
    # 1. Standard SNI Extension
    entry = b"\x00" + struct.pack(">H", len(sni_bytes)) + sni_bytes
    name_list = struct.pack(">H", len(entry)) + entry
    sni_ext = b"\x00\x00" + struct.pack(">H", len(name_list)) + name_list
    
    extensions = sni_ext

    # 2. TLS 1.3 Base Extensions
    if use_tls13:
        sup_ver = b"\x00\x2b" + struct.pack(">H", 3) + b"\x02\x03\x04"
        sig_algs = b"\x00\x0d" + struct.pack(">H", 8) + b"\x00\x06\x08\x04\x08\x05\x04\x03"
        key_share = b"\x00\x33" + struct.pack(">H", 36) + b"\x00\x1d" + struct.pack(">H", 32) + os.urandom(32)
        extensions += sup_ver + sig_algs + key_share

    # 3. Build basic ClientHello Body (to calculate base size)
    hello_body_base = (
        struct.pack(">H", 0x0303) +          # TLS 1.2 legacy version
        os.urandom(32) +                     # Random
        b"\x20" + os.urandom(32) +           # 32-byte Session ID
        struct.pack(">H", 6) + b"\x00\x2f\x00\x35\x00\x9c" + # Ciphers
        b"\x01\x00"                          # Compression (null)
    )
    
    # Calculate current size (Handshake header 4 bytes + Record header 5 bytes = 9 bytes overhead)
    base_len = len(hello_body_base) + 2 + len(extensions) + 9
    if base_len >= target_size:
        print(f"[!] Target size {target_size} is too small for base ClientHello ({base_len}B)")
        sys.exit(1)

    # 4. Calculate Padding Size
    # Padding Extension Header is 4 bytes (Type 2 + Length 2)
    padding_needed = target_size - base_len - 4
    if padding_needed > 65535:
        print(f"[!] Padding too large ({padding_needed}B). Max is 65535.")
        sys.exit(1)

    # 5. Add Padding Extension (Type 21 / 0x0015)
    padding_ext = b"\x00\x15" + struct.pack(">H", padding_needed) + (b"\x00" * padding_needed)
    extensions += padding_ext

    # 6. Rebuild Final ClientHello Body
    ext_block = struct.pack(">H", len(extensions)) + extensions
    hello_body = hello_body_base + ext_block
    
    # Handshake Header (Type 1 + Length 3)
    handshake = b"\x01" + len(hello_body).to_bytes(3, "big") + hello_body
    
    return handshake

def create_tls_records(handshake, max_record_size=16384):
    """Splits the handshake into TLS Records (default max 16KB per RFC)."""
    records = []
    for i in range(0, len(handshake), max_record_size):
        chunk = handshake[i:i+max_record_size]
        record = b"\x16\x03\x01" + struct.pack(">H", len(chunk)) + chunk
        records.append(record)
    return records

def test_padding(target, port, sni, target_size, mode, delay):
    print(f"[*] Target: {target}:{port}")
    print(f"[*] SNI: '{sni}' (Valid & Small)")
    print(f"[*] Target ClientHello Size: {target_size} bytes")
    print(f"[*] Mode: {mode} | Delay: {delay}s\n")

    try:
        handshake = build_padded_clienthello(sni, target_size)
        print(f"[+] Handshake built with Padding: {len(handshake)} bytes")
    except Exception as e:
        print(f"[!] Build Error: {e}"); return

    # Split into records (needed if size > 16KB)
    records = create_tls_records(handshake)
    print(f"[+] Split into {len(records)} TLS record(s)")

    try:
        sock = socket.create_connection((target, port), timeout=5.0)
        sock.settimeout(5.0)
        print("[+] TCP 3-way handshake completed\n")
    except Exception as e:
        print(f"[!] TCP Connect failed: {e}"); return

    try:
        if mode == "single":
            print("[*] Sending as a single stream...")
            for rec in records:
                sock.sendall(rec)
        elif mode == "fragmented":
            print("[*] Sending TLS records with delay (Fragmentation)...")
            for i, rec in enumerate(records):
                print(f"    -> Sending Record {i+1}/{len(records)} ({len(rec)}B)")
                sock.sendall(rec)
                time.sleep(delay)

        print("\n[*] Waiting for Server Response...")
        try:
            data = sock.recv(4096)
            if not data:
                print("[!] Result: CONN_CLOSED (Polite Reject / WAF block)")
            elif data[0] == 0x15:
                print(f"[!] Result: TLS_ALERT (Level={data[5]}, Desc={data[6]})")
            elif data[0] == 0x16:
                print("[+] Result: TLS_HANDSHAKE (ACCEPTED! Bypass Worked!)")
            else:
                print(f"[?] Result: UNKNOWN (First byte: 0x{data[0]:02x})")
        except socket.timeout:
            print("[!] Result: NO_RESPONSE (Timeout)")
            
    except ConnectionResetError:
        print("\n[!] Result: TCP_RST (WAF rejected the padded request)")
    except Exception as e:
        print(f"\n[!] Error: {e}")
    finally:
        sock.close()

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("-t", "--target", required=True)
    ap.add_argument("-p", "--port", type=int, default=443)
    ap.add_argument("-s", "--sni", default="example.com", help="Valid SNI (keep it small)")
    ap.add_argument("-z", "--size", type=int, default=20000, help="Target total size (e.g., 20000)")
    ap.add_argument("-m", "--mode", choices=["single", "fragmented"], default="single")
    ap.add_argument("-d", "--delay", type=float, default=0.2)
    
    args = ap.parse_args()
    test_padding(args.target, args.port, args.sni, args.size, args.mode, args.delay)
