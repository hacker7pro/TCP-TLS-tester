#!/usr/bin/env python3
"""
Advanced Cipher Suite Tester
----------------------------
Purpose: Test WAF/ADFS behavior against various Cipher Suite attacks:
         1. Cipher Flooding (DoS)
         2. NULL Ciphers (No Encryption)
         3. Weak/Legacy Ciphers (Downgrade)
         4. Malformed Lengths (Parser Desync)
         5. Invalid/Random Ciphers
         6. GREASE Values
Authorized testing only!
"""

import socket
import struct
import os
import time
import argparse
import sys

def build_custom_hello(sni_str, ciphers_bytes, tls_version=0x0303, use_tls13=False):
    """Constructs a ClientHello with specific Ciphers bytes."""
    sni_bytes = sni_str.encode()
    
    # 1. SNI Extension
    entry = b"\x00" + struct.pack(">H", len(sni_bytes)) + sni_bytes
    name_list = struct.pack(">H", len(entry)) + entry
    sni_ext = b"\x00\x00" + struct.pack(">H", len(name_list)) + name_list

    extensions = sni_ext
    
    # 2. Optional TLS 1.3 Extensions (if needed)
    if use_tls13:
        sup_ver = b"\x00\x2b" + struct.pack(">H", 3) + b"\x02\x03\x04"
        sig_algs = b"\x00\x0d" + struct.pack(">H", 8) + b"\x00\x06\x08\x04\x08\x05\x04\x03"
        key_share = b"\x00\x33" + struct.pack(">H", 36) + b"\x00\x1d" + struct.pack(">H", 32) + os.urandom(32)
        extensions += sup_ver + sig_algs + key_share

    ext_block = struct.pack(">H", len(extensions)) + extensions

    # 3. Assemble ClientHello
    hello_body = (
        struct.pack(">H", tls_version) +          # Version
        os.urandom(32) +                          # Random
        b"\x20" + os.urandom(32) +                # Session ID
        struct.pack(">H", len(ciphers_bytes)) + ciphers_bytes + # Cipher Suites
        b"\x01\x00" +                             # Compression (Null)
        ext_block
    )
    
    handshake = b"\x01" + len(hello_body).to_bytes(3, "big") + hello_body
    record = b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake
    
    return record

def probe_ciphers(target, port, sni, ciphers_bytes, tls_version=0x0303, use_tls13=False, timeout=5.0):
    try:
        ch = build_custom_hello(sni, ciphers_bytes, tls_version, use_tls13)
    except Exception as e:
        return f"BUILD_ERROR: {e}"

    try:
        sock = socket.create_connection((target, port), timeout=timeout)
        sock.settimeout(timeout)
        
        start_time = time.time()
        sock.sendall(ch)
        time.sleep(0.2)
        
        try:
            data = sock.recv(4096)
            elapsed = time.time() - start_time
        except socket.timeout:
            return "NO_RESPONSE (Timeout / Potential DoS)"
            
        if not data:
            return "CONN_CLOSED (Dropped)"
        elif data[0] == 0x15:
            return f"TLS_ALERT (Level={data[5]}, Desc={data[6]})"
        elif data[0] == 0x16:
            return f"TLS_HANDSHAKE (Accepted in {elapsed:.2f}s!)"
        else:
            return f"UNKNOWN (First byte: 0x{data[0]:02x})"
            
    except ConnectionResetError:
        return "TCP_RST (WAF blocked)"
    except Exception as e:
        return f"IO_ERROR: {str(e)[:30]}"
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

    # Normal valid ciphers for baseline
    valid_ciphers = b"\x13\x01\x13\x02\x13\x03\xc0\x2b\xc0\x2f"

    # Test Variants
    tests = [
        # 1. Baseline
        ("baseline", valid_ciphers, 0x0303, True),
        
        # 2. NULL Ciphers (No Encryption)
        ("null_cipher", b"\x00\x00", 0x0303, False),
        ("null_mix", b"\x00\x00\x00\x01\x00\x02", 0x0303, False),
        
        # 3. Weak Ciphers (RC4, 3DES)
        ("weak_rc4", b"\x00\x05\x00\x04", 0x0303, False),
        ("weak_3des", b"\x00\x0a", 0x0303, False),
        
        # 4. TLS 1.0 / 1.1 Downgrade
        ("tls10_downgrade", b"\x00\x2f\x00\x35", 0x0301, False),
        ("tls11_downgrade", b"\x00\x2f\x00\x35", 0x0302, False),
        
        # 5. Malformed Length (Odd number of bytes)
        # Ciphers must be 2 bytes each. 3 bytes will cause offset desync.
        ("malformed_odd_len", b"\x13\x01\x13", 0x0303, True),
        
        # 6. Invalid / Unknown Ciphers
        ("invalid_all_ff", b"\xff\xff" * 10, 0x0303, False),
        ("invalid_random", b"\x99\x99\x88\x88\x77\x77", 0x0303, False),
        
        # 7. GREASE Values (Chrome uses these to test parser robustness)
        ("grease_0a0a", b"\x0a\x0a", 0x0303, True),
        ("grease_1a1a", b"\x1a\x1a\x2a\x2a", 0x0303, True),
        
        # 8. Cipher Flooding (High CPU)
        ("flood_1000", b"\x99\x99" * 1000, 0x0303, False),
        ("flood_5000", b"\x99\x99" * 5000, 0x0303, False),
    ]

    print(f"{'#':<3} {'Variant':<22} {'Cipher Size':<12} {'Result'}")
    print("-" * 95)

    for i, (name, ciphers, version, tls13) in enumerate(tests, 1):
        size_str = f"{len(ciphers)} B"
        print(f"{i:<3} {name:<22} {size_str:<12} ", end="", flush=True)
        result = probe_ciphers(args.target, args.port, args.host, ciphers, version, tls13)
        print(result)
        time.sleep(0.4)

if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════════════════╗
║  Advanced Cipher Tester — Authorized Testing Only            ║
╚══════════════════════════════════════════════════════════════╝
""")
    main()
