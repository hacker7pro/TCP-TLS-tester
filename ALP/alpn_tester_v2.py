#!/usr/bin/env python3
"""
ALPN Tester v2 - Advanced Payloads & Custom Injection
-----------------------------------------------------
Purpose: Test WAF and ADFS behavior against malformed, overlong,
         and custom ALPN tokens in the TLS ClientHello.
Authorized testing only!

Usage:
    sudo python3 alpn_tester_v2.py -t <target> -H <sni>
    sudo python3 alpn_tester_v2.py -t <target> -H <sni> -a "h2,http/1.1,custom"
"""

import socket
import struct
import os
import time
import argparse
import sys

def build_clienthello_with_alpn(sni_str, alpn_tokens, use_tls13=True):
    """Constructs a ClientHello with a custom ALPN extension."""
    sni_bytes = sni_str.encode()
    
    # 1. SNI Extension
    entry = b"\x00" + struct.pack(">H", len(sni_bytes)) + sni_bytes
    name_list = struct.pack(">H", len(entry)) + entry
    sni_ext = b"\x00\x00" + struct.pack(">H", len(name_list)) + name_list

    # 2. ALPN Extension
    alpn_data = b""
    for token in alpn_tokens:
        # Token length must be 1 byte. If > 255, it will crash struct.pack.
        # We cap it at 255 for safe transmission, but allow WAF to see truncation.
        safe_len = min(len(token), 255)
        alpn_data += bytes([safe_len]) + token[:safe_len]
        
    alpn_body = struct.pack(">H", len(alpn_data)) + alpn_data
    # ALPN Extension Type is 16 (0x0010)
    alpn_ext = b"\x00\x10" + struct.pack(">H", len(alpn_body)) + alpn_body 

    extensions = sni_ext + alpn_ext

    # 3. TLS 1.3 Base Extensions
    if use_tls13:
        sup_ver = b"\x00\x2b" + struct.pack(">H", 3) + b"\x02\x03\x04"
        sig_algs = b"\x00\x0d" + struct.pack(">H", 8) + b"\x00\x06\x08\x04\x08\x05\x04\x03"
        key_share = b"\x00\x33" + struct.pack(">H", 36) + b"\x00\x1d" + struct.pack(">H", 32) + os.urandom(32)
        extensions += sup_ver + sig_algs + key_share

    # 4. Assemble ClientHello
    ext_block = struct.pack(">H", len(extensions)) + extensions
    hello_body = (
        struct.pack(">H", 0x0303) +          # Version
        os.urandom(32) +                     # Random
        b"\x20" + os.urandom(32) +           # Session ID
        struct.pack(">H", 6) + b"\x00\x2f\x00\x35\x00\x9c" + # Ciphers
        b"\x01\x00" +                        # Compression
        ext_block
    )
    
    handshake = b"\x01" + len(hello_body).to_bytes(3, "big") + hello_body
    record = b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake
    
    return record

def probe_alpn(target, port, sni, alpn_tokens, timeout=5.0):
    try:
        ch = build_clienthello_with_alpn(sni, alpn_tokens)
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
            return "TLS_HANDSHAKE (ServerHello received - ALPN Accepted!)"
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
    ap.add_argument("-a", "--alpn", help="Custom ALPN tokens (comma separated, e.g., 'h2,http/1.1,foo')")
    args = ap.parse_args()

    print(f"[*] Target: {args.target}:{args.port} | SNI: {args.host}\n")

    if args.alpn:
        # Custom ALPN Mode
        tokens = [t.strip().encode() for t in args.alpn.split(",")]
        print(f"[*] Testing Custom ALPN: {tokens}")
        result = probe_alpn(args.target, args.port, args.host, tokens)
        print(f"    -> Result: {result}")
        return

    # Pre-defined ALPN Test Variants
    tests = [
        # --- BASELINE (Valid) ---
        ("normal_h2",        [b"h2"]),
        ("normal_http1",     [b"http/1.1"]),
        ("both_standard",    [b"h2", b"http/1.1"]),
        
        # --- LEGACY / OBSOLETE ---
        ("spdy_3",           [b"spdy/3"]),
        ("spdy_2",           [b"spdy/2"]),
        ("http_1_0",         [b"http/1.0"]),
        ("h2c_cleartext",    [b"h2c"]),
        
        # --- EDGE CASES & CONFUSION ---
        ("empty_token",      [b""]),
        ("unknown_proto",    [b"foo", b"bar"]),
        ("duplicate_h2",     [b"h2", b"h2", b"h2"]),
        ("adfs_custom",      [b"adfs", b"SAML"]),
        
        # --- MALFORMED / BYPASS ATTEMPTS ---
        ("overlong_token",   [b"A" * 255]),          # RFC 7301 max is 255
        ("crlf_injection",   [b"h2\r\nX-Evil: 1"]),  # Header injection
        ("null_byte_mid",    [b"h2\x00http/1.1"]),   # Null byte smuggling
        ("null_byte_end",    [b"h2\x00"]),           # C-string truncation test
        ("unicode_h2",       [b"h\xc2\xb2"]),        # Unicode 'h²'
        
        # --- DOS / FLOODING ---
        ("flood_100_h2",     [b"h2"] * 100),         # Buffer overflow test
        ("huge_list",        [b"h2", b"http/1.1"] * 50),
    ]

    print(f"{'#':<3} {'ALPN Variant':<20} {'Tokens (truncated)':<30} {'Result'}")
    print("-" * 95)

    for i, (name, tokens) in enumerate(tests, 1):
        # Shorten representation for display
        tokens_repr = str([t[:10] for t in tokens])[:28]
        result = probe_alpn(args.target, args.port, args.host, tokens)
        print(f"{i:<3} {name:<20} {tokens_repr:<30} {result}")
        time.sleep(0.4)

if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════════════════╗
║  ALPN Tester v2 — Authorized Security Testing Only           ║
╚══════════════════════════════════════════════════════════════╝
""")
    main()
