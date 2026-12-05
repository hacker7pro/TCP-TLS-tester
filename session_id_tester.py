#!/usr/bin/env python3
"""
Session ID Tester - TLS ClientHello
-----------------------------------
Purpose: Test WAF and ADFS behavior against oversized, malformed, 
         and null-byte Session IDs to check for parser bypass or buffer issues.
Authorized testing only!

Usage:
    sudo python3 session_id_tester.py -t <target> -H <sni>
"""

import socket
import struct
import os
import time
import argparse
import sys

def build_clienthello_with_sid(sni_str, session_id_bytes, declared_sid_len=None):
    """Constructs a ClientHello with custom Session ID."""
    sni_bytes = sni_str.encode()
    
    # 1. SNI Extension
    entry = b"\x00" + struct.pack(">H", len(sni_bytes)) + sni_bytes
    name_list = struct.pack(">H", len(entry)) + entry
    sni_ext = b"\x00\x00" + struct.pack(">H", len(name_list)) + name_list

    # 2. TLS 1.3 Base Extensions (Minimal for acceptance)
    sup_ver = b"\x00\x2b" + struct.pack(">H", 3) + b"\x02\x03\x04"
    sig_algs = b"\x00\x0d" + struct.pack(">H", 8) + b"\x00\x06\x08\x04\x08\x05\x04\x03"
    key_share = b"\x00\x33" + struct.pack(">H", 36) + b"\x00\x1d" + struct.pack(">H", 32) + os.urandom(32)
    
    extensions = sni_ext + sup_ver + sig_algs + key_share
    ext_block = struct.pack(">H", len(extensions)) + extensions

    # 3. Session ID Logic
    if declared_sid_len is None:
        declared_sid_len = len(session_id_bytes)
    else:
        # If declared length is manipulated, limit it to 1 byte (255 max)
        declared_sid_len = min(declared_sid_len, 255)

    # 4. Assemble ClientHello
    hello_body = (
        struct.pack(">H", 0x0303) +          # Version
        os.urandom(32) +                     # Random
        bytes([declared_sid_len]) + session_id_bytes + # Session ID
        struct.pack(">H", 6) + b"\x00\x2f\x00\x35\x00\x9c" + # Ciphers
        b"\x01\x00" +                        # Compression
        ext_block
    )
    
    handshake = b"\x01" + len(hello_body).to_bytes(3, "big") + hello_body
    record = b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake
    
    return record

def probe_sid(target, port, sni, sid_bytes, declared_len=None, timeout=5.0):
    try:
        ch = build_clienthello_with_sid(sni, sid_bytes, declared_len)
    except Exception as e:
        return f"BUILD_ERROR: {e}"

    try:
        sock = socket.create_connection((target, port), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(ch)
        time.sleep(0.2)
        
        try:
            data = sock.recv(4096)
        except socket.timeout:
            return "NO_RESPONSE (Timeout)"
            
        if not data:
            return "CONN_CLOSED (WAF/Server dropped)"
        elif data[0] == 0x15:
            return f"TLS_ALERT (Level={data[5]}, Desc={data[6]})"
        elif data[0] == 0x16:
            return "TLS_HANDSHAKE (ServerHello received - Accepted!)"
        else:
            return f"UNKNOWN (First byte: 0x{data[0]:02x})"
            
    except ConnectionResetError:
        return "TCP_RST (WAF actively blocked)"
    except Exception as e:
        return f"IO_ERROR: {e}"
    finally:
        try: sock.close()
        except: pass

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-t", "--target", required=True)
    ap.add_argument("-p", "--port", type=int, default=443)
    ap.add_argument("-H", "--host", default="adfs.spacex.com", help="SNI")
    args = ap.parse_args()

    print(f"[*] Target: {args.target}:{args.port} | SNI: {args.host}\n")

    # Session ID Test Variants
    tests = [
        # (Name, Session ID Bytes, Declared Length)
        
        # --- BASELINE ---
        ("normal_32",          os.urandom(32),  None),
        
        # --- LENGTH EDGE CASES ---
        ("empty_0",            b"",             None),
        ("one_byte",           b"A",            None),
        
        # --- OVERLONG / OVERSIZED (Buffer Tests) ---
        ("oversize_100",       os.urandom(100), None),
        ("oversize_255",       os.urandom(255), None),
        ("oversize_1024",      os.urandom(1024),None), # Will be truncated by TCP but declared length is valid
        ("null_32",            b"\x00" * 32,    None),
        ("null_255",           b"\x00" * 255,   None),
        
        # --- MALFORMED LENGTH (Desync Tests) ---
        ("mismatch_32_as_0",   os.urandom(32),  0),
        ("mismatch_32_as_255", os.urandom(32),  255),
        ("mismatch_100_as_32", os.urandom(100), 32),
    ]

    print(f"{'#':<3} {'Session ID Variant':<22} {'Actual Len':<12} {'Declared Len':<12} {'Result'}")
    print("-" * 95)

    for i, (name, sid, decl_len) in enumerate(tests, 1):
        actual_len = len(sid)
        decl_len_str = str(decl_len) if decl_len is not None else "Auto"
        result = probe_sid(args.target, args.port, args.host, sid, decl_len)
        print(f"{i:<3} {name:<22} {actual_len:<12} {decl_len_str:<12} {result}")
        time.sleep(0.4)

if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════════════════╗
║  Session ID Tester — Authorized Security Testing Only        ║
╚══════════════════════════════════════════════════════════════╝
""")
    main()
