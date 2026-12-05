#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║  TCP Low Window Size Conversation Simulator                         ║
║  Enhanced Payload Edition                                           ║
║                                                                      ║
║  Payload Types (set PAYLOAD_TYPE):                                   ║
║   "http"           → real HTTP request  (GET/POST/PUT/…)            ║
║   "random_bits"    → random binary bytes 0x00–0xFF                  ║
║   "random_alpha"   → random letters A–Z a–z                         ║
║   "random_numbers" → random digits 0–9                              ║
║   "random_alnum"   → random A–Z a–z 0–9 mix                        ║
║   "pattern"        → repeating byte pattern                         ║
║   "hex"            → fixed hex string decoded to bytes              ║
║   "custom"         → raw bytes you define                           ║
║                                                                      ║
║  Flow:                                                               ║
║   Phase 1 → 3-Way Handshake  (SYN → SYN-ACK → ACK)                ║
║   Phase 2 → Loop: Send PSH+ACK+payload → Wait ACK → Repeat         ║
║   Phase 3 → Clean TCP Teardown                                       ║
║                                                                      ║
║  Total Time = SEND_DURATION + Σ(response RTTs)  [auto-calculated]   ║
║  Library: Scapy ≥ 2.5  |  sudo python3 tcp_low_window.py           ║
╚══════════════════════════════════════════════════════════════════════╝
"""

import os, sys, time, random, signal, string, platform
from scapy.all import IP, TCP, Raw, send, sr1, sniff, conf
from igp_utils import (
    IS_WINDOWS, IS_LINUX, IS_MACOS, OS,
    require_admin, get_iface_ip, get_iface_mac,
    list_interfaces, check_scapy,
    setup_rst_block, teardown_rst_block,
)

conf.verb = 0  # Suppress Scapy output

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 1 — TARGET CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════

TARGET_IP   = "192.168.1.100"         # Hint: Destination IP of the target server.

TARGET_PORT = 80                      # Hint: Destination TCP port.
                                      #       80=HTTP  443=HTTPS  22=SSH  21=FTP
                                      #       25=SMTP  3306=MySQL  8080=HTTP-alt

INTERFACE   = "eth0"                  # Hint: Outgoing network interface name.

SRC_IP      = ""                      # Hint: Source IP. "" = auto-detect from INTERFACE.

SRC_PORT    = random.randint(1025, 65000)
                                      # Hint: Ephemeral source TCP port (auto-random).
                                      #       Fix to a constant for capture reproducibility.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 2 — LOW WINDOW SIZE
# ═══════════════════════════════════════════════════════════════════════

WINDOW_SIZE = 4                       # Hint: TCP Receive Window we advertise to the server.
                                      #       Server CANNOT send more bytes than this per round.
                                      #       Normal OS: 65535+  |  Low: 1–64  |  Attack: 1–8
                                      #       1 = server sends exactly 1 byte per send cycle.
                                      #       Keeps server connections open and resource-bound.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 3 — PAYLOAD TYPE  (choose one)
# ═══════════════════════════════════════════════════════════════════════

PAYLOAD_TYPE = "http"                 # Hint: Which payload to send in each PSH+ACK packet.
                                      #
                                      #  ┌─────────────────┬───────────────────────────────────┐
                                      #  │ PAYLOAD_TYPE    │ What is sent                      │
                                      #  ├─────────────────┼───────────────────────────────────┤
                                      #  │ "http"          │ Full HTTP request (see §3A)       │
                                      #  │ "random_bits"   │ Random binary 0x00–0xFF           │
                                      #  │ "random_alpha"  │ Random A–Z a–z letters only       │
                                      #  │ "random_numbers"│ Random 0–9 digits only            │
                                      #  │ "random_alnum"  │ Random A–Z a–z 0–9 mix            │
                                      #  │ "pattern"       │ Repeating byte pattern            │
                                      #  │ "hex"           │ Decoded hex string                │
                                      #  │ "custom"        │ Your own raw bytes                │
                                      #  └─────────────────┴───────────────────────────────────┘

PAYLOAD_SIZE = 64                     # Hint: Bytes per packet for random/pattern/hex types.
                                      #       "http"   → size = full HTTP request (auto)
                                      #       "custom" → size = len(PAYLOAD_CUSTOM) (auto)
                                      #       All other types → exactly PAYLOAD_SIZE bytes.

RANDOM_FRESH_PER_PACKET = True        # Hint: Applies to random_bits / random_alpha /
                                      #       random_numbers / random_alnum.
                                      #       True  = new random content generated EVERY packet.
                                      #               Each packet has different random bytes.
                                      #               Better for testing randomness-based filters.
                                      #       False = random content generated ONCE at startup,
                                      #               same bytes reused for all packets.
                                      #               Better for reproducible captures.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 3A — HTTP PAYLOAD  (used when PAYLOAD_TYPE = "http")
# ═══════════════════════════════════════════════════════════════════════

HTTP_METHOD   = "GET"                 # Hint: HTTP request method.
                                      #       GET     → retrieve a resource (no body)
                                      #       POST    → submit data (body required)
                                      #       HEAD    → like GET but server sends no body
                                      #       PUT     → replace a resource (body required)
                                      #       DELETE  → remove a resource (no body)
                                      #       OPTIONS → query allowed methods (no body)
                                      #       PATCH   → partial update (body required)

HTTP_PATH     = "/"                   # Hint: Request URI — path and optional query string.
                                      #       Examples:
                                      #         "/"
                                      #         "/index.html"
                                      #         "/api/v1/users"
                                      #         "/search?q=test&page=1"
                                      #         "/admin/login.php"

HTTP_VERSION  = "HTTP/1.1"           # Hint: Protocol version.
                                      #       "HTTP/1.0" → no persistent connections
                                      #       "HTTP/1.1" → persistent connections (default)

HTTP_HOST     = TARGET_IP             # Hint: Value for the Host header.
                                      #       Change to domain name if the server uses
                                      #       virtual hosting (e.g., "www.example.com").

HTTP_HEADERS  = {                     # Hint: Additional request headers sent after Host:.
                                      #       Add, remove, or modify any header here.
    "User-Agent":      "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
                                      # Hint: Identifies the client software.
                                      #       Change to simulate different browsers/bots.
    "Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                                      # Hint: Content types the client accepts.
    "Accept-Language": "en-US,en;q=0.5",
                                      # Hint: Preferred response language.
    "Accept-Encoding": "gzip, deflate",
                                      # Hint: Supported compression encodings.
    "Connection":      "keep-alive",  # Hint: "keep-alive" = reuse connection; "close" = close after response.
    "Cache-Control":   "no-cache",    # Hint: Instructs server/proxies not to serve cached response.
    "Pragma":          "no-cache",    # Hint: HTTP/1.0 backward-compat cache bypass.
}

HTTP_BODY         = ""               # Hint: Request body — required for POST, PUT, PATCH.
                                      #       Leave "" for GET, HEAD, DELETE, OPTIONS.
                                      #
                                      #       Form data example:
                                      #         "username=admin&password=test&submit=Login"
                                      #
                                      #       JSON example (set HTTP_CONTENT_TYPE accordingly):
                                      #         '{"username":"admin","password":"test"}'
                                      #
                                      #       XML example:
                                      #         '<?xml version="1.0"?><root><id>1</id></root>'

HTTP_CONTENT_TYPE = "application/x-www-form-urlencoded"
                                      # Hint: Content-Type header for body-carrying methods.
                                      #       "application/x-www-form-urlencoded" → HTML forms
                                      #       "application/json"                  → JSON API
                                      #       "application/xml"                   → XML data
                                      #       "multipart/form-data"               → file uploads
                                      #       "text/plain"                        → plain text

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 3B — NON-HTTP PAYLOAD OPTIONS
# ═══════════════════════════════════════════════════════════════════════

PAYLOAD_PATTERN = b"\xAA\xBB"        # Hint: For "pattern" type — bytes cycled to fill PAYLOAD_SIZE.
                                      #       b"\x41"      → "AAAA…" (all A's)
                                      #       b"\xAA\xBB"  → alternating 0xAA 0xBB
                                      #       b"\xDE\xAD\xBE\xEF" → repeating deadbeef
                                      #       b"\x00"      → null bytes
                                      #       b"\xFF"      → all-ones (0xFF)

PAYLOAD_HEX     = "deadbeefcafebabe001122334455667788aabbccddeeff00112233445566778899"
                                      # Hint: For "hex" type — hex string decoded to raw bytes.
                                      #       Must be even-length (2 hex chars = 1 byte).
                                      #       Truncated or padded with \x00 to reach PAYLOAD_SIZE.
                                      #       Useful for injecting known magic bytes or signatures.
                                      #       Example: "90909090" → NOP sled (4 bytes)

PAYLOAD_CUSTOM  = (                  # Hint: For "custom" type — your own raw byte sequence.
    b"CUSTOM_PAYLOAD_DATA_HERE"       #       Can be any bytes object.
    b"\x00\x01\x02\x03\x04\x05"      #       Binary safe — null bytes allowed.
)                                     #       Size of this object is used as payload size.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 4 — TIMING CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════

SEND_DURATION       = 10.0            # Hint: PURE SENDING TIME budget in seconds.
                                      #       Only time inside send() + INTER_SEND_DELAY
                                      #       counts. Response waits do NOT deplete this.
                                      #       Total elapsed = SEND_DURATION + Σ(RTTs)

INTER_SEND_DELAY    = 0.1             # Hint: Pause between sends (counted toward budget).
                                      #       Packets ≈ SEND_DURATION / INTER_SEND_DELAY
                                      #       0.0  → burst / unlimited
                                      #       0.1  → ~100 packets per 10s budget
                                      #       0.5  → ~20 packets per 10s budget
                                      #       1.0  → ~10 packets per 10s budget

ACK_TIMEOUT         = 5.0             # Hint: Seconds to wait for server ACK per packet.
                                      #       Counts toward total response time (not budget).
                                      #       Increase for high-latency or WAN targets.

MAX_PACKETS         = 50_000          # Hint: Hard packet cap regardless of budget.

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 5 — ADVANCED / TCP OPTIONS
# ═══════════════════════════════════════════════════════════════════════

ISN             = random.randint(100_000, 4_000_000_000)
                                      # Hint: Initial Sequence Number. Randomised by default.

IP_TTL          = 64                  # Hint: IP TTL. 64=Linux, 128=Windows, 255=Cisco.

AUTO_IPTABLES   = True                # Hint: Block kernel RST so Scapy owns the TCP session.
                                      #       Required — without this the kernel sends RST
                                      #       and kills the connection before data exchange.

VERBOSE         = True                # Hint: True = per-packet details. False = summary only.

# ═══════════════════════════════════════════════════════════════════════
#  PAYLOAD BUILDERS
# ═══════════════════════════════════════════════════════════════════════

def _build_http() -> bytes:
    """
    Construct a valid HTTP request from the HTTP_* configuration variables.

    Structure:
      {METHOD} {PATH} {VERSION}\r\n
      Host: {HTTP_HOST}\r\n
      [Content-Type: ...]\r\n       ← only for POST/PUT/PATCH with body
      [Content-Length: ...]\r\n     ← auto-calculated
      {HTTP_HEADERS...}\r\n
      \r\n
      {HTTP_BODY}                   ← only for POST/PUT/PATCH
    """
    method   = HTTP_METHOD.upper()
    body_b   = HTTP_BODY.encode() if isinstance(HTTP_BODY, str) else HTTP_BODY
    has_body = method in ("POST", "PUT", "PATCH") and body_b

    lines = []

    # ── Request line ──────────────────────────────────────────────────
    lines.append(f"{method} {HTTP_PATH} {HTTP_VERSION}")
                                      # Hint: Request-Line — first line of HTTP request.
                                      #       FORMAT: METHOD SP Request-URI SP HTTP-Version CRLF

    # ── Mandatory Host header ─────────────────────────────────────────
    lines.append(f"Host: {HTTP_HOST}")
                                      # Hint: Host is mandatory in HTTP/1.1 (RFC 7230 §5.4).
                                      #       Servers use this for virtual hosting.

    # ── Body-related headers ──────────────────────────────────────────
    if has_body:
        lines.append(f"Content-Type: {HTTP_CONTENT_TYPE}")
                                      # Hint: Tells server how to parse the body.
        lines.append(f"Content-Length: {len(body_b)}")
                                      # Hint: Number of bytes in body — MUST be accurate.
                                      #       Mismatch causes server to wait or truncate.

    # ── Custom headers ────────────────────────────────────────────────
    for k, v in HTTP_HEADERS.items():
        lines.append(f"{k}: {v}")
                                      # Hint: Each header: "Name: Value"
                                      #       Terminated with CRLF (\r\n) between headers.

    # ── Header terminator ─────────────────────────────────────────────
    lines.append("")                  # Hint: Blank line (\r\n\r\n) separates headers from body.
                                      #       Server reads headers until it sees this blank line.

    request_b = "\r\n".join(lines).encode("utf-8")

    if has_body:
        request_b += body_b          # Hint: Body appended directly after the blank line.
                                      #       No CRLF before body — Content-Length defines boundary.

    return request_b


def _build_random_bits(size: int) -> bytes:
    """Random binary bytes 0x00–0xFF using OS entropy source."""
    return os.urandom(size)
                                      # Hint: os.urandom = cryptographically strong random bytes.
                                      #       Each byte can be any value 0x00 to 0xFF.
                                      #       Completely unpredictable — good for fuzzing.


def _build_random_alpha(size: int) -> bytes:
    """Random ASCII letters A–Z a–z only."""
    return "".join(random.choices(string.ascii_letters, k=size)).encode()
                                      # Hint: string.ascii_letters = "abcdefghijklmnopqrstuvwxyz
                                      #                               ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                      #       Printable — appears as text in Wireshark/tcpdump.
                                      #       Useful for testing string-based detection rules.


def _build_random_numbers(size: int) -> bytes:
    """Random ASCII digits 0–9 only."""
    return "".join(random.choices(string.digits, k=size)).encode()
                                      # Hint: string.digits = "0123456789"
                                      #       Each byte is 0x30–0x39 (ASCII '0' to '9').
                                      #       Looks like a numeric sequence in payload analysis.


def _build_random_alnum(size: int) -> bytes:
    """Random ASCII letters A–Z a–z AND digits 0–9 mixed."""
    charset = string.ascii_letters + string.digits
    return "".join(random.choices(charset, k=size)).encode()
                                      # Hint: 62 possible characters per byte position.
                                      #       All printable — resembles base62 tokens or IDs.
                                      #       Good for simulating realistic application traffic.


def _build_pattern(size: int) -> bytes:
    """Repeating byte pattern — cycled to exactly PAYLOAD_SIZE bytes."""
    if not PAYLOAD_PATTERN:
        return b"\x00" * size
    return (PAYLOAD_PATTERN * (size // len(PAYLOAD_PATTERN) + 1))[:size]
                                      # Hint: Pattern is tiled then sliced to exact size.
                                      #       b"\xAA\xBB" × 32 → "AABBAA…" for 64 bytes.
                                      #       Useful for oscilloscope-style capture analysis.


def _build_hex() -> bytes:
    """Decode PAYLOAD_HEX string to bytes, truncated/padded to PAYLOAD_SIZE."""
    raw = bytes.fromhex(PAYLOAD_HEX) # Hint: Hex string "deadbeef" → b'\xde\xad\xbe\xef'
                                      #       Two hex chars = one byte.
    if len(raw) >= PAYLOAD_SIZE:
        return raw[:PAYLOAD_SIZE]    # Hint: Truncate if hex decodes to more than PAYLOAD_SIZE.
    return raw + b"\x00" * (PAYLOAD_SIZE - len(raw))
                                      # Hint: Pad with null bytes if hex is shorter than PAYLOAD_SIZE.


def _build_custom() -> bytes:
    return PAYLOAD_CUSTOM            # Hint: Exactly as defined — no size adjustment.
                                      #       len(PAYLOAD_CUSTOM) becomes the effective PAYLOAD_SIZE.


# ── Dispatcher ──────────────────────────────────────────────────────────

def build_payload() -> bytes:
    """
    Build and return one payload based on PAYLOAD_TYPE.
    Called once per packet when RANDOM_FRESH_PER_PACKET=True,
    or once at startup when RANDOM_FRESH_PER_PACKET=False.
    """
    t = PAYLOAD_TYPE.lower().strip()

    if   t == "http":            return _build_http()
    elif t == "random_bits":     return _build_random_bits(PAYLOAD_SIZE)
    elif t == "random_alpha":    return _build_random_alpha(PAYLOAD_SIZE)
    elif t == "random_numbers":  return _build_random_numbers(PAYLOAD_SIZE)
    elif t == "random_alnum":    return _build_random_alnum(PAYLOAD_SIZE)
    elif t == "pattern":         return _build_pattern(PAYLOAD_SIZE)
    elif t == "hex":             return _build_hex()
    elif t == "custom":          return _build_custom()
    else:
        sys.exit(f"[!] Unknown PAYLOAD_TYPE='{PAYLOAD_TYPE}'. "
                 "Choose: http random_bits random_alpha random_numbers "
                 "random_alnum pattern hex custom")


def preview_payload():
    """Print a human-readable preview of the payload before sending."""
    sample = build_payload()
    n      = min(48, len(sample))
    chunk  = sample[:n]

    hex_str = " ".join(f"{b:02x}" for b in chunk)
    asc_str = "".join(chr(b) if 32 <= b < 127 else "·" for b in chunk)
    suffix  = f"  …+{len(sample)-n}B" if len(sample) > n else ""

    print(f"\n  {'─' * 66}")
    print(f"  PAYLOAD PREVIEW")
    print(f"  {'─' * 66}")
    print(f"  Type    : {PAYLOAD_TYPE}")
    print(f"  Size    : {len(sample)} bytes  "
          f"({'per packet, freshly generated' if RANDOM_FRESH_PER_PACKET and PAYLOAD_TYPE.startswith('random') else 'fixed for all packets'})")
    print(f"  Hex     : {hex_str}{suffix}")
    print(f"  ASCII   : {asc_str}{suffix}")
    print(f"  {'─' * 66}\n")


# ═══════════════════════════════════════════════════════════════════════
#  RST BLOCKING — handled cross-platform by igp_utils
# ═══════════════════════════════════════════════════════════════════════
# igp_utils.setup_rst_block()   → iptables (Linux) | netsh (Windows) | pfctl (macOS)
# igp_utils.teardown_rst_block()→ auto-called at exit (atexit registered in igp_utils)

def setup_iptables():
    setup_rst_block(TARGET_IP, SRC_PORT)

# ═══════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════

def get_iface_ip(iface: str) -> str:
    ip = get_if_addr(iface)
    if ip and ip != "0.0.0.0":
        return ip
    raise RuntimeError(f"[!] Cannot auto-detect IP for '{iface}'. Set SRC_IP manually.")

def flags_str(f) -> str:
    names = {0x01:"FIN", 0x02:"SYN", 0x04:"RST", 0x08:"PSH", 0x10:"ACK", 0x20:"URG"}
    return "+".join(v for k, v in names.items() if f & k) or "NONE"

# ═══════════════════════════════════════════════════════════════════════
#  PHASE 1 — TCP 3-WAY HANDSHAKE
# ═══════════════════════════════════════════════════════════════════════

def do_handshake(src_ip: str) -> tuple:
    """SYN → SYN-ACK → ACK. Returns (server_next_seq, our_next_seq)."""

    print(f"\n{'━' * 68}")
    print(f"  [PHASE 1]  3-Way Handshake")
    print(f"{'━' * 68}")

    # ── SYN ───────────────────────────────────────────────────────────
    syn = IP(src=src_ip, dst=TARGET_IP, ttl=IP_TTL) / TCP(
        sport   = SRC_PORT,
        dport   = TARGET_PORT,
        flags   = "S",             # Hint: SYN — connection initiation. Only SYN bit set.
        seq     = ISN,             # Hint: Our Initial Sequence Number.
        window  = WINDOW_SIZE,     # Hint: Advertise LOW window from packet #1.
        options = [("MSS", 1460)], # Hint: Max Segment Size — standard 1460 for Ethernet.
    )

    print(f"  → SYN       SEQ={ISN}  WIN={WINDOW_SIZE}  [low window from start]")
    t0      = time.perf_counter()
    syn_ack = sr1(syn, iface=INTERFACE, timeout=10)
    rtt     = time.perf_counter() - t0

    if not syn_ack or TCP not in syn_ack:
        sys.exit(f"[!] No SYN-ACK from {TARGET_IP}:{TARGET_PORT} — host down or port closed")

    if not (syn_ack[TCP].flags & 0x02 and syn_ack[TCP].flags & 0x10):
        sys.exit(f"[!] Unexpected flags={flags_str(syn_ack[TCP].flags)} (want SYN+ACK)")

    srv_isn  = syn_ack[TCP].seq
    srv_win  = syn_ack[TCP].window
    print(f"  ← SYN-ACK   SEQ={srv_isn}  WIN={srv_win}  (server window={srv_win}B)")

    # ── ACK ───────────────────────────────────────────────────────────
    our_seq = ISN + 1          # Hint: SYN consumed one sequence number → next is ISN+1.
    srv_seq = srv_isn + 1      # Hint: Server's SYN consumed one seq → our ACK = srv_isn+1.

    ack = IP(src=src_ip, dst=TARGET_IP, ttl=IP_TTL) / TCP(
        sport  = SRC_PORT,
        dport  = TARGET_PORT,
        flags  = "A",          # Hint: ACK — completes handshake (no data yet).
        seq    = our_seq,
        ack    = srv_seq,
        window = WINDOW_SIZE,  # Hint: Keep low window in every packet we send.
    )
    send(ack, iface=INTERFACE)

    print(f"  → ACK       SEQ={our_seq}  ACK={srv_seq}  WIN={WINDOW_SIZE}")
    print(f"\n  ✓ Handshake complete  RTT={rtt*1000:.1f}ms  "
          f"Server-WIN={srv_win}B  Our-WIN={WINDOW_SIZE}B\n")

    return srv_seq, our_seq

# ═══════════════════════════════════════════════════════════════════════
#  PHASE 2 — DATA EXCHANGE LOOP
# ═══════════════════════════════════════════════════════════════════════

def do_data_loop(src_ip: str, server_seq: int, our_seq: int) -> dict:
    """
    Core exchange loop — PSH+ACK+payload  →  wait server ACK  →  repeat.

    Budget logic:
      send_budget decrements: send() time + INTER_SEND_DELAY
      response wait time: NOT counted (added separately to total)
      Total elapsed = send_budget_used + Σ(all RTTs)
    """

    # ── Determine initial payload ──────────────────────────────────────
    is_random_type  = PAYLOAD_TYPE in ("random_bits","random_alpha",
                                        "random_numbers","random_alnum")
    fresh_per_pkt   = is_random_type and RANDOM_FRESH_PER_PACKET

    static_payload  = build_payload() if not fresh_per_pkt else None
    pkt_count       = 0
    timeouts        = 0
    send_budget     = SEND_DURATION
    total_resp_time = 0.0
    resp_times      = []
    send_times      = []

    bpf = (f"tcp and src host {TARGET_IP} and src port {TARGET_PORT} "
           f"and dst host {src_ip} and dst port {SRC_PORT}")

    est_pkts = int(SEND_DURATION / (INTER_SEND_DELAY if INTER_SEND_DELAY > 0 else 0.001))
    est_pkts = min(est_pkts, MAX_PACKETS)
    pload_sz = len(static_payload) if static_payload else PAYLOAD_SIZE

    print(f"{'━' * 68}")
    print(f"  [PHASE 2]  Data Exchange")
    print(f"{'━' * 68}")
    print(f"  Window Size      : {WINDOW_SIZE}B  ← throttles server to {WINDOW_SIZE}B/round")
    print(f"  Payload Type     : {PAYLOAD_TYPE}")
    print(f"  Payload Size     : {pload_sz}B per packet")
    print(f"  Fresh/Packet     : {fresh_per_pkt}")
    print(f"  Send Budget      : {SEND_DURATION}s  (response waits not counted)")
    print(f"  Inter-Send Delay : {INTER_SEND_DELAY}s  → ~{est_pkts} packets expected")
    print(f"  ACK Timeout      : {ACK_TIMEOUT}s")
    print(f"{'─' * 68}\n")

    wall_start = time.perf_counter()

    while send_budget > 0 and pkt_count < MAX_PACKETS:

        # ── Build payload for this packet ──────────────────────────────
        payload = build_payload() if fresh_per_pkt else static_payload
                                      # Hint: When fresh_per_pkt=True, a brand-new random
                                      #       payload is generated for each individual packet.
                                      #       Defeats payload-matching / signature IDS rules.

        # ── Build TCP packet ───────────────────────────────────────────
        pkt = IP(
            src = src_ip,
            dst = TARGET_IP,
            ttl = IP_TTL,
        ) / TCP(
            sport  = SRC_PORT,
            dport  = TARGET_PORT,
            flags  = "PA",             # Hint: PSH+ACK — push data immediately + acknowledge.
            seq    = our_seq,          # Hint: Advances by len(payload) after each send.
            ack    = server_seq,       # Hint: Acknowledges server's data received so far.
            window = WINDOW_SIZE,      # Hint: THE KEY — low window in EVERY data packet.
                                       #       Server checks this window before each send.
        ) / Raw(
            load = payload             # Hint: Application payload — the user-selected bytes.
        )

        # ── SEND PHASE — counted toward budget ─────────────────────────
        t_s = time.perf_counter()
        send(pkt, iface=INTERFACE)

        if INTER_SEND_DELAY > 0:      # Hint: Optional throttle (also counted toward budget).
            time.sleep(INTER_SEND_DELAY)

        t_e          = time.perf_counter()
        elapsed_send = t_e - t_s
        send_budget -= elapsed_send
        pkt_count   += 1
        our_seq     += len(payload)
        send_times.append(elapsed_send)

        if VERBOSE:
            # Show first 12 hex bytes of payload as a preview
            phex = payload[:12].hex(" ") + ("…" if len(payload) > 12 else "")
            print(f"  [{pkt_count:>5}] → PSH+ACK  "
                  f"SEQ={our_seq - len(payload):<12}  "
                  f"ACK={server_seq:<12}  "
                  f"WIN={WINDOW_SIZE}  {len(payload)}B")
            print(f"           payload : {phex}")

        # ── RESPONSE WAIT — NOT counted toward budget ──────────────────
        t_r = time.perf_counter()
        responses = sniff(
            iface   = INTERFACE,
            filter  = bpf,
            count   = 1,              # Hint: Capture exactly one response packet.
            timeout = ACK_TIMEOUT,    # Hint: Stop waiting after ACK_TIMEOUT seconds.
        )
        t_r_end       = time.perf_counter()
        elapsed_resp  = t_r_end - t_r
        total_resp_time += elapsed_resp
        resp_times.append(elapsed_resp)

        # ── Process server response ────────────────────────────────────
        if responses:
            resp = responses[0]
            if TCP in resp:
                f       = resp[TCP].flags
                datalen = len(resp[Raw]) if Raw in resp else 0

                if datalen > 0:
                    server_seq = resp[TCP].seq + datalen
                    # Hint: Advance server_seq by bytes server sent us.
                    #       Since WINDOW_SIZE is tiny, datalen ≤ WINDOW_SIZE typically.

                if VERBOSE:
                    print(f"           ← {flags_str(f):<12}  "
                          f"SEQ={resp[TCP].seq}  ACK={resp[TCP].ack}  "
                          f"WIN={resp[TCP].window}  "
                          f"Data={datalen}B  RTT={elapsed_resp*1000:.1f}ms  "
                          f"Budget={send_budget:.3f}s\n")

                if resp[TCP].flags & 0x04:  # RST
                    print(f"\n  [!] RST from server at packet {pkt_count}")
                    break
                if resp[TCP].flags & 0x01:  # FIN
                    print(f"\n  [!] FIN from server at packet {pkt_count} — ACKing")
                    fin_ack = IP(src=src_ip, dst=TARGET_IP, ttl=IP_TTL) / TCP(
                        sport=SRC_PORT, dport=TARGET_PORT, flags="A",
                        seq=our_seq, ack=resp[TCP].seq + 1, window=WINDOW_SIZE)
                    send(fin_ack, iface=INTERFACE)
                    break
        else:
            timeouts += 1
            if VERBOSE:
                print(f"           ← TIMEOUT ({ACK_TIMEOUT}s)  "
                      f"[total timeouts={timeouts}]  Budget={send_budget:.3f}s\n")

    # ── Compile results ────────────────────────────────────────────────
    send_used   = SEND_DURATION - max(0.0, send_budget)
    total_calc  = send_used + total_resp_time
    wall        = time.perf_counter() - wall_start
    pload_bytes = pkt_count * pload_sz

    return dict(
        pkt_count       = pkt_count,
        payload_sz      = pload_sz,
        total_bytes     = pload_bytes,
        timeouts        = timeouts,
        send_used       = send_used,
        resp_time       = total_resp_time,
        total_calc      = total_calc,
        wall            = wall,
        avg_rtt         = (total_resp_time / pkt_count) if pkt_count else 0,
        min_rtt         = min(resp_times) if resp_times else 0,
        max_rtt         = max(resp_times) if resp_times else 0,
        pps_send        = (pkt_count / send_used) if send_used > 0 else 0,
        pps_eff         = (pkt_count / wall) if wall > 0 else 0,
        our_seq         = our_seq,
        server_seq      = server_seq,
    )

# ═══════════════════════════════════════════════════════════════════════
#  PHASE 3 — TCP TEARDOWN
# ═══════════════════════════════════════════════════════════════════════

def do_teardown(src_ip: str, our_seq: int, server_seq: int):
    """FIN+ACK → FIN+ACK → ACK."""
    print(f"\n{'━' * 68}")
    print(f"  [PHASE 3]  TCP Teardown")
    print(f"{'━' * 68}")

    fin = IP(src=src_ip, dst=TARGET_IP, ttl=IP_TTL) / TCP(
        sport=SRC_PORT, dport=TARGET_PORT,
        flags="FA",            # Hint: FIN+ACK — we signal end of data while ACKing server.
        seq=our_seq, ack=server_seq, window=WINDOW_SIZE)
    send(fin, iface=INTERFACE)
    print(f"  → FIN+ACK   SEQ={our_seq}  ACK={server_seq}")

    bpf = f"tcp and src host {TARGET_IP} and src port {TARGET_PORT} and dst port {SRC_PORT}"
    resp = sniff(iface=INTERFACE, filter=bpf, count=1, timeout=5)

    if resp and TCP in resp[0]:
        r = resp[0]
        print(f"  ← {flags_str(r[TCP].flags):<10}  SEQ={r[TCP].seq}  ACK={r[TCP].ack}")
        final = IP(src=src_ip, dst=TARGET_IP, ttl=IP_TTL) / TCP(
            sport=SRC_PORT, dport=TARGET_PORT,
            flags="A",         # Hint: Final ACK — acknowledges server's FIN.
            seq=our_seq + 1,   # Hint: FIN consumed one sequence number.
            ack=r[TCP].seq + 1, window=WINDOW_SIZE)
        send(final, iface=INTERFACE)
        print(f"  → ACK       SEQ={our_seq + 1}  ACK={r[TCP].seq + 1}")
    else:
        print(f"  [!] No server FIN received (may have already RST or closed)")

    print(f"\n  ✓ Connection closed\n")

# ═══════════════════════════════════════════════════════════════════════
#  SUMMARY
# ═══════════════════════════════════════════════════════════════════════

def print_summary(src_ip: str, s: dict):
    sep = "═" * 68
    print(f"\n{sep}")
    print(f"  SESSION SUMMARY")
    print(f"{sep}")
    print(f"  Target             : {TARGET_IP}:{TARGET_PORT}")
    print(f"  Source             : {src_ip}:{SRC_PORT}")
    print(f"  Window Advertised  : {WINDOW_SIZE} bytes  ← LOW WINDOW")
    print(f"{'─' * 68}")
    print(f"  PAYLOAD")
    print(f"{'─' * 68}")
    print(f"  Type               : {PAYLOAD_TYPE}")
    print(f"  Size / Packet      : {s['payload_sz']} bytes")
    print(f"  Fresh per Packet   : {RANDOM_FRESH_PER_PACKET} "
          f"({'unique every packet' if RANDOM_FRESH_PER_PACKET else 'same for all'})")
    if PAYLOAD_TYPE == "http":
        print(f"  HTTP Method        : {HTTP_METHOD}  {HTTP_PATH}  {HTTP_VERSION}")
        print(f"  HTTP Host          : {HTTP_HOST}")
        if HTTP_BODY:
            preview = HTTP_BODY[:40] + ("…" if len(HTTP_BODY) > 40 else "")
            print(f"  HTTP Body          : {preview}")
    elif PAYLOAD_TYPE == "pattern":
        print(f"  Pattern Bytes      : {PAYLOAD_PATTERN.hex()}")
    elif PAYLOAD_TYPE == "hex":
        print(f"  Hex String         : {PAYLOAD_HEX[:40]}{'…' if len(PAYLOAD_HEX) > 40 else ''}")
    print(f"{'─' * 68}")
    print(f"  TRAFFIC")
    print(f"{'─' * 68}")
    print(f"  Packets Sent       : {s['pkt_count']}")
    print(f"  Total Data Sent    : {s['total_bytes']} bytes  ({s['total_bytes']/1024:.2f} KB)")
    print(f"  Timeouts           : {s['timeouts']}")
    print(f"{'─' * 68}")
    print(f"  TIMING BREAKDOWN")
    print(f"{'─' * 68}")
    print(f"  SEND_DURATION      : {SEND_DURATION:.3f}s  (configured budget)")
    print(f"  Send Time Used     : {s['send_used']:.3f}s")
    print(f"  Σ Response RTTs    : {s['resp_time']:.3f}s  (NOT counted in budget)")
    print(f"  {'─' * 46}")
    print(f"  Total Elapsed      : {s['total_calc']:.3f}s  ← AUTO-CALCULATED")
    print(f"                       = {s['send_used']:.3f}s  (send budget)")
    print(f"                       + {s['resp_time']:.3f}s  (Σ RTTs)")
    print(f"  Wall Clock         : {s['wall']:.3f}s  (actual measured)")
    print(f"{'─' * 68}")
    print(f"  RATE STATISTICS")
    print(f"{'─' * 68}")
    print(f"  Avg RTT            : {s['avg_rtt']*1000:.1f}ms")
    print(f"  Min / Max RTT      : {s['min_rtt']*1000:.1f}ms / {s['max_rtt']*1000:.1f}ms")
    print(f"  Send Rate          : {s['pps_send']:.1f} pkt/s  (send budget only)")
    print(f"  Effective Rate     : {s['pps_eff']:.1f} pkt/s  (incl. response waits)")
    print(f"{sep}\n")

# ═══════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════

def main():
    require_admin('tcp_low_window.py')
    check_scapy()

    src_ip = SRC_IP if SRC_IP else get_iface_ip(INTERFACE)

    print(f"\n{'═' * 68}")
    print(f"  TCP LOW WINDOW SIZE CONVERSATION SIMULATOR")
    print(f"{'═' * 68}")
    print(f"  Target         : {TARGET_IP}:{TARGET_PORT}")
    print(f"  Source         : {src_ip}:{SRC_PORT}")
    print(f"  Window Size    : {WINDOW_SIZE} bytes  ← low window (normal = 65535+)")
    print(f"  Payload Type   : {PAYLOAD_TYPE}")
    print(f"  Send Budget    : {SEND_DURATION}s  +  Σ(RTTs) = Total Time")
    print(f"  Inter Delay    : {INTER_SEND_DELAY}s")
    print(f"{'═' * 68}")

    # Payload preview
    preview_payload()

    if AUTO_IPTABLES:
        setup_iptables()

    def _sigint(sig, frm):
        print("\n\n  [!] Interrupted.")
        sys.exit(0)
    signal.signal(signal.SIGINT, _sigint)

    try:
        server_seq, our_seq = do_handshake(src_ip)
        stats               = do_data_loop(src_ip, server_seq, our_seq)
        do_teardown(src_ip, stats["our_seq"], stats["server_seq"])
        print_summary(src_ip, stats)
    finally:
        teardown_rst_block()   # igp_utils: remove iptables/netsh/pfctl RST rules


if __name__ == "__main__":
    main()
