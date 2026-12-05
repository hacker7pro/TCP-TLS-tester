# 📘 README — TLS/HTTP Bypass Testing Scripts (Tamil + English)

> ⚠️ **AUTHORIZED TESTING ONLY** / **அனுமதிக்கப்பட்ட சோதனைக்கு மட்டும்**
> Unauthorized use against systems you don't own is **illegal**.
> உங்களுக்கு சொந்தமில்லாத சிஸ்டம்களில் அனுமதியின்றி பயன்படுத்துவது **சட்டவிரோதம்**.

---

## 🗂️ Table of Contents / உள்ளடக்கம்

1. [fragment_bypass.py](#1-fragment_bypasspy)
2. [http_chunked_bypass.py](#2-http_chunked_bypasspy)
3. [ip_frag_bypass.py](#3-ip_frag_bypasspy)
4. [padding_bypass.py](#4-padding_bypasspy)
5. [sni_tester.py](#5-sni_testerpy)
6. [tcp_oob_bypass.py](#6-tcp_oob_bypasspy)
7. [Common Concepts / பொதுவான கருத்துக்கள்](#common-concepts)

---

## 1. `fragment_bypass.py`

### 🇬🇧 English
**Main Purpose:** Split a large TLS ClientHello into multiple TLS records (or TCP segments) to bypass WAF/Load-Balancer **16KB size limits**.

**Concept / Where it's used:**
- Many WAFs / AWS ALB / Azure Front Door have a **16KB inspection limit** on the first TLS record.
- If the ClientHello exceeds 16KB, the WAF may **drop** the connection or **skip inspection** and pass it through.
- By fragmenting the same ClientHello into many small records, the WAF sees only tiny pieces — it cannot reassemble them to find the malicious payload (e.g. a massive SNI containing injection strings).

**Tests you can do:**
| Mode | What it tests |
|---|---|
| `tls_record` | Server accepts ClientHello split across many **TLS records** |
| `tcp_segment` | Server accepts one big record split across **TCP segments** |
| `both` | Combination — TLS records *and* TCP segmentation |

#### 🎛️ Command Parameters / கட்டளை அளவுருக்கள்

| Flag | Type | Default | Description (EN) | விளக்கம் (TA) |
|---|---|---|---|---|
| `-t, --target` | str | **required** | Target IP or hostname | Target IP அல்லது hostname |
| `-p, --port` | int | `443` | Target port | Target port |
| `-s, --sni-len` | int | `20000` | SNI length in bytes (must be >16KB to trigger the WAF limit) | SNI-இன் அளவு (bytes-ல்); WAF limit-ஐ தூண்ட >16KB இருக்க வேண்டும் |
| `-m, --mode` | choice | `tls_record` | `tls_record` / `tcp_segment` / `both` | Fragmentation வகை |
| `-f, --frag-size` | int | `4000` | Fragment size in bytes | ஒரு fragment-இன் அளவு (bytes) |
| `-d, --delay` | float | `0.1` | Delay between fragments (seconds) | Fragments-க்கு இடையே தாமதம் (வினாடிகள்) |

**Usage / பயன்பாடு:**
```bash
python3 fragment_bypass.py -t <target> -p 443 -s 20000 -m tls_record
python3 fragment_bypass.py -t <target> -p 443 -s 20000 -m tcp_segment -f 2000 -d 0.05
python3 fragment_bypass.py -t <target> -p 443 -s 20000 -m both -f 4000 -d 0.1
```

**Result interpretation / Output பொருள்:**
- `TLS_HANDSHAKE` → ✅ Bypass worked / Bypass வெற்றி
- `TLS_ALERT` → ❌ Server rejected / Server reject செய்தது
- `TCP_RST` → ❌ WAF actively blocked / WAF block செய்தது
- `NO_RESPONSE` → ⚠️ Timeout / silently dropped / Timeout / silently drop

---

### 🇮🇳 தமிழ்
**முக்கிய நோக்கம்:** ஒரு பெரிய TLS ClientHello-ஐ பல TLS records (அல்லது TCP segments) ஆக பிரித்து, WAF/Load-Balancer-இன் **16KB அளவு வரம்பை** தவிர்ப்பது.

**கருத்து / எங்கே பயன்படுத்தப்படுகிறது:**
- பல WAF-கள் / AWS ALB / Azure Front Door முதல் TLS record-க்கு **16KB inspection limit** வைத்திருக்கும்.
- ClientHello 16KB-ஐ விட பெரியதாக இருந்தால், WAF அதை **drop** செய்யலாம் அல்லது **inspect செய்யாமல்** விட்டுவிடலாம்.
- அதே ClientHello-ஐ பல சிறிய records ஆக பிரித்து அனுப்பினால், WAF-ஆல் reassemble செய்ய முடியாது — எனவே malicious payload (உ.ம். பெரிய SNI-யில் injection string) WAF-ஐ தாண்டி backend-ஐ சேரும்.

**சோதிக்கக்கூடியவை:**
| Mode | என்ன சோதிக்கிறது |
|---|---|
| `tls_record` | பல **TLS records** ஆக பிரித்த ClientHello-ஐ server ஏற்கிறதா |
| `tcp_segment` | ஒரு பெரிய record-ஐ பல **TCP segments** ஆக பிரித்து ஏற்கிறதா |
| `both` | இரண்டும் சேர்ந்து — TLS records **மற்றும்** TCP segmentation |

**Output பொருள்:**
- `TLS_HANDSHAKE` → ✅ Bypass வெற்றி
- `TLS_ALERT` → ❌ Server reject செய்தது
- `TCP_RST` → ❌ WAF block செய்தது
- `NO_RESPONSE` → ⚠️ Timeout / silently drop

---

## 2. `http_chunked_bypass.py`

### 🇬🇧 English
**Main Purpose:** Complete a **valid TLS handshake**, then send a **large HTTP POST using `Transfer-Encoding: chunked`** to bypass WAF body-size limits.

**Concept / Where it's used:**
- WAFs often enforce a **max body size** (e.g. 8KB, 16KB) based on the `Content-Length` header.
- With `Transfer-Encoding: chunked`, **no Content-Length** is sent — the body arrives in small chunks, each preceded by its hex length.
- Some WAFs inspect only the first chunk or fail to assemble all chunks, letting large payloads through to the backend (e.g. SQLi/XSS payloads >16KB).

**Tests you can do:**
- Confirm the backend **accepts chunked encoding** end-to-end.
- Check if the WAF **reassembles** chunks for inspection or **only inspects the first chunk**.
- Test large payload delivery (>16KB, >100KB) without triggering `413 Payload Too Large`.
- Distinguish between a **WAF block (403/406/413)** vs a **backend response (200/400/500)**.

#### 🎛️ Command Parameters / கட்டளை அளவுருக்கள்

| Flag | Type | Default | Description (EN) | விளக்கம் (TA) |
|---|---|---|---|---|
| `-t, --target` | str | **required** | Target IP | Target IP |
| `-p, --port` | int | `443` | Target port | Target port |
| `-H, --host` | str | `example.com` | SNI and `Host:` header value | SNI மற்றும் `Host:` header-இன் மதிப்பு |
| `-u, --path` | str | `/` | URL path for POST request | POST request-க்கான URL path |
| `-s, --size` | int | `20000` | Total payload size (bytes) | மொத்த payload அளவு (bytes) |
| `-c, --chunk` | int | `1000` | Chunk size per HTTP chunk | ஒரு HTTP chunk-இன் அளவு |
| `-d, --delay` | float | `0.05` | Delay between chunks (seconds) | Chunks-க்கு இடையே தாமதம் (வினாடிகள்) |

**Usage / பயன்பாடு:**
```bash
python3 http_chunked_bypass.py -t <target> -p 443 -H example.com -u /api/upload -s 20000 -c 1000 -d 0.05
```

**Result interpretation / Output பொருள்:**
- `200` / `400` / `500` → ✅ Request **reached backend** — bypass worked
- `403` / `406` / `413` → ❌ WAF blocked it
- `NO_RESPONSE` / `TCP_RST` → ❌ WAF dropped connection

---

### 🇮🇳 தமிழ்
**முக்கிய நோக்கம்:** **Valid TLS handshake** முடித்த பிறகு, **`Transfer-Encoding: chunked`** பயன்படுத்தி பெரிய HTTP POST அனுப்பி, WAF body-size வரம்பை தவிர்ப்பது.

**கருத்து / எங்கே பயன்படுத்தப்படுகிறது:**
- WAF-கள் பெரும்பாலும் `Content-Length` header அடிப்படையில் **max body size** (உ.ம். 8KB, 16KB) enforce செய்யும்.
- `chunked` encoding-இல் **Content-Length இல்லை** — body சிறிய chunks ஆக வரும், ஒவ்வொரு chunk-க்கும் முன் அதன் hex length இருக்கும்.
- சில WAF-கள் முதல் chunk-ஐ மட்டும் inspect செய்யும், அல்லது அனைத்து chunks-ஐயும் சேர்த்து inspect செய்ய தவறும் — எனவே பெரிய payload (உ.ம். 16KB-க்கு மேற்பட்ட SQLi/XSS) backend-ஐ சேரும்.

**Output பொருள்:**
- `200` / `400` / `500` → ✅ Backend-ஐ சேர்ந்தது — bypass வெற்றி
- `403` / `406` / `413` → ❌ WAF block
- `NO_RESPONSE` / `TCP_RST` → ❌ WAF drop

---

## 3. `ip_frag_bypass.py`

### 🇬🇧 English
**Main Purpose:** Fragment the TLS ClientHello at the **IP layer (L3)** into tiny IP fragments (e.g. 8 bytes) to bypass WAFs that **do not properly reassemble IP fragments**.

**Concept / Where it's used:**
- IP fragmentation splits a TCP segment into multiple IP packets (each carrying an offset).
- Some WAFs / hardware firewalls **cannot reassemble IP fragments** properly and either:
  - Drop all fragments (DoS protection), or
  - **Pass fragments uninspected** to the backend.
- If the server **can** reassemble, it will accept the ClientHello and reply with `ServerHello` — proving the WAF failed.
- This is a classic **IDS/IPS evasion** technique used in red-team engagements.

**⚠️ Requires:** `sudo` (raw sockets via Scapy)

**Tests you can do:**
- Does the WAF reassemble **8-byte IP fragments** correctly?
- Does the WAF drop fragments (DoS protection) or pass them (evasion)?
- Does the backend respond with `ServerHello` / `RST` / nothing?

#### 🎛️ Command Parameters / கட்டளை அளவுருக்கள்

| Flag | Type | Default | Description (EN) | விளக்கம் (TA) |
|---|---|---|---|---|
| `-t, --target` | str | **required** | Target IP | Target IP |
| `-p, --port` | int | `443` | Target port | Target port |
| `-s, --size` | int | `5000` | Total payload size (bytes) | மொத்த payload அளவு (bytes) |
| `-f, --frag` | int | `8` | IP fragment size in bytes — **must be a multiple of 8** | IP fragment அளவு — **8-இன் multiple** ஆக இருக்க வேண்டும் |

**Usage / பயன்பாடு:**
```bash
sudo python3 ip_frag_bypass.py -t <target> -p 443 -s 5000 -f 8
sudo python3 ip_frag_bypass.py -t <target> -p 443 -s 20000 -f 16
```

**Result interpretation / Output பொருள்:**
- `TLS_HANDSHAKE` (ServerHello) → ✅ Bypass worked (backend reassembled, WAF didn't)
- `TCP_RST` → ❌ WAF blocked
- `NO_RESPONSE` → ⚠️ Dropped silently (also a form of block)

---

### 🇮🇳 தமிழ்
**முக்கிய நோக்கம்:** TLS ClientHello-ஐ **IP layer (L3)**-இல் மிகச் சிறிய fragments (உ.ம். 8 bytes) ஆக பிரித்து, **IP fragments-ஐ சரியாக reassemble செய்யாத** WAF-களை தவிர்ப்பது.

**கருத்து / எங்கே பயன்படுத்தப்படுகிறது:**
- IP fragmentation ஒரு TCP segment-ஐ பல IP packets ஆக பிரிக்கும்.
- சில WAF-கள் / hardware firewalls **IP fragments-ஐ சரியாக reassemble செய்ய முடியாது**:
  - எல்லா fragments-ஐயும் drop செய்யலாம் (DoS protection), அல்லது
  - Fragments-ஐ **inspect செய்யாமல்** backend-க்கு அனுப்பலாம்.
- Server **reassemble செய்ய முடிந்தால்**, ClientHello-ஐ ஏற்று `ServerHello` அனுப்பும் — WAF தோற்றது என்பதற்கான அடையாளம்.
- இது red-team engagements-இல் பயன்படுத்தப்படும் classic **IDS/IPS evasion** technique.

**⚠️ தேவை:** `sudo` (Scapy raw sockets)

**Output பொருள்:**
- `TLS_HANDSHAKE` → ✅ Bypass வெற்றி
- `TCP_RST` → ❌ WAF block
- `NO_RESPONSE` → ⚠️ Silently drop

---

## 4. `padding_bypass.py`

### 🇬🇧 English
**Main Purpose:** Keep the **SNI small and valid** (e.g. `example.com`) but **inflate the ClientHello to >16KB** using the **TLS Padding Extension (type 21 / 0x0015)**.

**Concept / Where it's used:**
- A WAF may block based on **SNI length** (`sni > 255` bytes) or **total ClientHello size** (`> 16KB`).
- This script tests **which one** triggers the block:
  - If padding *alone* (without a huge SNI) triggers a block → WAF watches **total length**.
  - If padding passes but huge SNI blocks → WAF watches **SNI length**.
- The TLS Padding Extension is **RFC 7685 compliant** — servers ignore it, but it makes the packet huge.
- Useful for identifying **exactly which field** the WAF is inspecting.

**Tests you can do:**
- Does a **small valid SNI + huge padding** pass the WAF?
- Does a **large SNI** get blocked even with no padding? (cross-verify)
- Distinguish WAF rules based on **size** vs **field content**.

#### 🎛️ Command Parameters / கட்டளை அளவுருக்கள்

| Flag | Type | Default | Description (EN) | விளக்கம் (TA) |
|---|---|---|---|---|
| `-t, --target` | str | **required** | Target IP / hostname | Target IP / hostname |
| `-p, --port` | int | `443` | Target port | Target port |
| `-s, --sni` | str | `example.com` | **Valid, small SNI** (keep it short) | **Valid, சிறிய SNI** (சிறியதாக வைக்கவும்) |
| `-z, --size` | int | `20000` | Target total ClientHello size (bytes) | Target மொத்த ClientHello அளவு (bytes) |
| `-m, --mode` | choice | `single` | `single` (one stream) / `fragmented` (multi-record with delay) | `single` (ஒரு stream) / `fragmented` (delay உடன் பல records) |
| `-d, --delay` | float | `0.2` | Delay between records (fragmented mode only) | Records-க்கு இடையே தாமதம் (fragmented mode-ல் மட்டும்) |

**Usage / பயன்பாடு:**
```bash
# Single big record
python3 padding_bypass.py -t <target> -p 443 -s example.com -z 20000 -m single

# Fragmented (multiple TLS records with delay)
python3 padding_bypass.py -t <target> -p 443 -s example.com -z 20000 -m fragmented -d 0.2
```

**Result interpretation / Output பொருள்:**
- `TLS_HANDSHAKE` → ✅ WAF accepted padded ClientHello
- `TLS_ALERT` → ❌ Server/WAF rejected
- `TCP_RST` → ❌ WAF actively blocked
- `NO_RESPONSE` → ⚠️ Silently dropped

---

### 🇮🇳 தமிழ்
**முக்கிய நோக்கம்:** **SNI-ஐ சிறியதாகவும் valid-ஆகவும்** வைத்துக்கொண்டு (`example.com`), **TLS Padding Extension (type 21 / 0x0015)** பயன்படுத்தி ClientHello-ஐ **>16KB** ஆக பெரிதாக்குவது.

**கருத்து / எங்கே பயன்படுத்தப்படுகிறது:**
- ஒரு WAF **SNI length** (`sni > 255` bytes) அல்லது **மொத்த ClientHello அளவு** (`> 16KB`) அடிப்படையில் block செய்யலாம்.
- இந்த script **எந்த ஒன்று** block-ஐ தூண்டுகிறது என்பதை சோதிக்கிறது:
  - Padding மட்டும் (பெரிய SNI இல்லாமல்) block-ஐ தூண்டினால் → WAF **மொத்த length**-ஐ பார்க்கிறது.
  - Padding pass ஆனால் பெரிய SNI block ஆனால் → WAF **SNI length**-ஐ பார்க்கிறது.
- TLS Padding Extension **RFC 7685 compliant** — servers அதை ignore செய்யும், ஆனால் packet பெரிதாகும்.
- WAF **எந்த field-ஐ** inspect செய்கிறது என்பதை துல்லியமாக கண்டறிய உதவும்.

**Output பொருள்:**
- `TLS_HANDSHAKE` → ✅ WAF accept செய்தது
- `TLS_ALERT` → ❌ Server/WAF reject
- `TCP_RST` → ❌ WAF block
- `NO_RESPONSE` → ⚠️ Silently drop

---

## 5. `sni_tester.py`

### 🇬🇧 English
**Main Purpose:** A **complete SNI fuzzer** for TLS ClientHello — sends **70+ crafted SNI variants** to discover SNI validation weaknesses in the WAF, load balancer, or backend.

**Concept / Where it's used:**
- SNI parsing bugs are a common source of **SSRF, host-header injection, and WAF bypass**.
- Different parsers (WAF vs backend vs CDN) may **interpret the same SNI differently** — a classic **parser differential** attack.
- Examples: `\x00` in SNI may be truncated by one parser but not another; overlong UTF-8 dots (`\xc0\xae`) may normalize to `.` in one layer only; internal IPs (`10.0.1.10`, `127.0.0.1`, `169.254.169.254`) may bypass host-based ACLs.

**Test categories built-in (basic mode):**
| Category | Examples |
|---|---|
| Overlong UTF-8 | `adfs\xc0\xaespacex.com` |
| Internal IP subdomain | `10.0.1.10.adfs.spacex.com` |
| Null byte injection | `adfs.spacex.com\x00evil.com` |
| IP addresses | `10.0.1.50`, `127.0.0.1`, `169.254.169.254` |
| Path / CRLF / @ | `../../`, `\r\nX-Evil:1`, `user@host` |
| IDN homograph | Cyrillic `а` (U+0430) replacing `a` |
| DNS label boundaries | 63 / 64-char labels |
| Length boundaries | 255, 256, 512 |
| Wildcards | `*`, `*.spacex.com` |

**Special mode (multi-SNI, malformed length fields):**
- Multiple SNI entries in one ClientHello (`legit.com` + `evil.com`).
- **Declared length ≠ actual length** (`declared_sni_len=65535` but only 10 bytes sent).
- `declared_sni_len=0`, `declared_sni_len=1` (classic parser-differential probes).

#### 🎛️ Command Parameters / கட்டளை அளவுருக்கள்

| Flag | Type | Default | Description (EN) | விளக்கம் (TA) |
|---|---|---|---|---|
| `-t, --target` | str | **required** | Target IP / hostname | Target IP / hostname |
| `-p, --port` | int | `443` | Target port | Target port |
| `-m, --mode` | choice | `basic` | `basic` / `special` / `single` / `fuzz` / `all` | Test mode |
| `-s, --sni` | str | — | Custom SNI — **required for `single` mode** | Custom SNI — **`single` mode-க்கு கட்டாயம்** |
| `--fuzz-count` | int | `50` | Number of random SNI strings to generate (`fuzz` mode) | Random SNI strings எண்ணிக்கை (`fuzz` mode) |
| `--timeout` | float | `5.0` | Per-probe socket timeout (seconds) | ஒரு probe-க்கு socket timeout (வினாடிகள்) |
| `--delay` | float | `0.4` | Delay between probes (seconds) | Probes-க்கு இடையே தாமதம் (வினாடிகள்) |
| `--debug` | flag | off | Print raw response bytes (hex) | Raw response bytes (hex) print செய் |
| `--no-tls13` | flag | off | Omit TLS 1.3 extensions (old servers) | TLS 1.3 extensions விட்டுவிடு (பழைய servers) |

**Modes / Modes விளக்கம்:**
| Mode | What it does / என்ன செய்கிறது |
|---|---|
| `basic` | 70+ handcrafted SNI variants |
| `special` | Multi-SNI / malformed length-field ClientHellos |
| `single` | One custom SNI (`-s "..."`) |
| `fuzz` | N random binary SNI strings (`--fuzz-count 50`) |
| `all` | Basic + Special |

**Usage / பயன்பாடு:**
```bash
python3 sni_tester.py -t <target> -p 443 -m basic
python3 sni_tester.py -t <target> -m special --debug
python3 sni_tester.py -t <target> -m single -s "adfs.evil.com"
python3 sni_tester.py -t <target> -m fuzz --fuzz-count 100
python3 sni_tester.py -t <target> -m all --no-tls13 --timeout 3 --delay 0.2
```

**Result interpretation / Output பொருள்:**
- `TLS_HANDSHAKE (accepted)` → ✅ Server processed the SNI
- `TLS_ALERT desc=112 (unrecognized_name)` → SNI rejected but **parser reached SNI** (informative)
- `TLS_ALERT desc=50 (decode_error)` → **malformed input detected** — useful for parser-fuzz
- `TCP_RST` / `CONN_CLOSED` → WAF block
- `NO_RESPONSE` → silently dropped

> ℹ️ **`sni_tester.py` uses standard `socket` — no `sudo` required.**

---

### 🇮🇳 தமிழ்
**முக்கிய நோக்கம்:** TLS ClientHello-க்கான **முழுமையான SNI fuzzer** — **70+ வகையான SNI variants** அனுப்பி, WAF / load balancer / backend-இல் SNI validation பலவீனங்களை கண்டறிவது.

**கருத்து / எங்கே பயன்படுத்தப்படுகிறது:**
- SNI parsing bugs — **SSRF, host-header injection, WAF bypass**-க்கு பொதுவான காரணம்.
- வெவ்வேறு parsers (WAF vs backend vs CDN) **ஒரே SNI-ஐ வெவ்வேறு விதமாக** interpret செய்யலாம் — இது **parser differential** attack.
- உதாரணம்: `\x00`-ஐ ஒரு parser truncate செய்யும், இன்னொன்று செய்யாது; overlong UTF-8 dot (`\xc0\xae`) ஒரு layer-இல் மட்டும் `.` ஆக normalize ஆகும்; internal IPs (`10.0.1.10`, `127.0.0.1`, `169.254.169.254`) host-based ACL-ஐ bypass செய்யலாம்.

**Built-in test categories (basic mode):**
| Category | உதாரணம் |
|---|---|
| Overlong UTF-8 | `adfs\xc0\xaespacex.com` |
| Internal IP subdomain | `10.0.1.10.adfs.spacex.com` |
| Null byte injection | `adfs.spacex.com\x00evil.com` |
| IP addresses | `10.0.1.50`, `127.0.0.1`, `169.254.169.254` |
| Path / CRLF / @ | `../../`, `\r\nX-Evil:1`, `user@host` |
| IDN homograph | Cyrillic `а` (U+0430) → `a`-க்கு பதிலாக |
| DNS label boundaries | 63 / 64-char labels |
| Length boundaries | 255, 256, 512 |
| Wildcards | `*`, `*.spacex.com` |

**Special mode (multi-SNI, malformed length fields):**
- ஒரே ClientHello-இல் பல SNI entries (`legit.com` + `evil.com`).
- **Declared length ≠ actual length** (`declared_sni_len=65535` ஆனால் 10 bytes மட்டும்).
- `declared_sni_len=0`, `declared_sni_len=1` — classic parser-differential probes.

**Output பொருள்:**
- `TLS_HANDSHAKE` → ✅ SNI process ஆனது
- `TLS_ALERT desc=112` → SNI reject, ஆனால் **parser SNI-ஐ அடைந்தது** (informative)
- `TLS_ALERT desc=50` → **malformed input கண்டறியப்பட்டது** — parser-fuzz-க்கு பயனுள்ளது
- `TCP_RST` / `CONN_CLOSED` → WAF block
- `NO_RESPONSE` → silently drop

> ℹ️ **இந்த script standard `socket` பயன்படுத்துகிறது — `sudo` தேவையில்லை.**

---

## 6. `tcp_oob_bypass.py`

### 🇬🇧 English
**Main Purpose:** Use the **TCP `URG` flag + Urgent Pointer** to hide parts of the payload from WAF inspection.

**Concept / Where it's used:**
- TCP has a rarely-used **URG (Urgent)** flag and **urgent pointer** that tells the receiver "process this data out-of-band / ASAP."
- Some WAFs / IDS **do not inspect urgent data**, but the **target server DOES process it** (most stacks deliver urgent bytes inline).
- Classic **out-of-band (OOB) injection** — used for years in IDS/IPS evasion.
- Split payload:
  - **Part 1** (normal) → passes WAF
  - **Part 2** (marked URG, `urgptr` set) → **hidden from WAF**
  - **Part 3** (normal) → closes request
- The backend reassembles all 3 parts into one stream → injection succeeds.

**⚠️ Requires:** `sudo` (raw sockets via Scapy) **and** RST suppression:
```bash
sudo iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP
```

**Tests you can do:**
- Does the WAF **inspect urgent data** or **ignore it**?
- Does the backend **reassemble** normal + urgent + normal into one request?
- Two modes: `http` and `tls`.

#### 🎛️ Command Parameters / கட்டளை அளவுருக்கள்

| Flag | Type | Default | Description (EN) | விளக்கம் (TA) |
|---|---|---|---|---|
| `-t, --target` | str | **required** | Target IP | Target IP |
| `-p, --port` | int | `443` | Target port | Target port |
| `-H, --host` | str | `adfs.spacex.com` | SNI / `Host:` header value | SNI / `Host:` header மதிப்பு |
| `-m, --mode` | choice | `http` | `http` (port 80) / `tls` (port 443) | `http` (port 80) / `tls` (port 443) |

**Usage / பயன்பாடு:**
```bash
# Suppress local RSTs first
sudo iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP

# TLS mode
sudo python3 tcp_oob_bypass.py -t <target> -p 443 -H adfs.spacex.com -m tls

# HTTP mode
sudo python3 tcp_oob_bypass.py -t <target> -p 80  -H adfs.spacex.com -m http
```

**Result interpretation / Output பொருள்:**
- `TLS_HANDSHAKE` (ServerHello) → ✅ Bypass worked
- `TCP_RST` → ❌ WAF blocked
- `TCP_ACK` → ⚠️ Server accepted stream but no app-layer response
- `TLS_ALERT` → ❌ Server rejected (but reached backend)

---

### 🇮🇳 தமிழ்
**முக்கிய நோக்கம்:** **TCP `URG` flag + Urgent Pointer** பயன்படுத்தி, payload-இன் சில பகுதிகளை WAF inspection-இல் இருந்து மறைப்பது.

**கருத்து / எங்கே பயன்படுத்தப்படுகிறது:**
- TCP-இல் அரிதாக பயன்படுத்தப்படும் **URG (Urgent)** flag மற்றும் **urgent pointer** உள்ளது — receiver-க்கு "இந்த data-ஐ out-of-band / உடனே process செய்" என்று சொல்லும்.
- சில WAF-கள் / IDS **urgent data-ஐ inspect செய்யாது**, ஆனால் **target server அதை process செய்யும்** (பெரும்பாலான stacks urgent bytes-ஐ inline deliver செய்யும்).
- Classic **out-of-band (OOB) injection** — பல வருடங்களாக IDS/IPS evasion-இல் பயன்படுத்தப்படுகிறது.
- Payload பிரிவு:
  - **Part 1** (normal) → WAF-ஐ தாண்டும்
  - **Part 2** (URG, `urgptr` set) → **WAF-இல் இருந்து மறைக்கப்பட்டது**
  - **Part 3** (normal) → request-ஐ முடிக்கும்
- Backend மூன்று பகுதிகளையும் ஒரே stream ஆக reassemble செய்யும் → injection வெற்றி.

**⚠️ தேவை:** `sudo` (Scapy raw sockets) **மற்றும்** RST suppression:
```bash
sudo iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP
```

**Output பொருள்:**
- `TLS_HANDSHAKE` → ✅ Bypass வெற்றி
- `TCP_RST` → ❌ WAF block
- `TCP_ACK` → ⚠️ Stream accept ஆனது, app-layer response இல்லை (partial)
- `TLS_ALERT` → ❌ Server reject (ஆனால் backend-ஐ சேர்ந்தது)

---

## Common Concepts / பொதுவான கருத்துக்கள்

### 🌐 Key insight across all scripts / அனைத்து scripts-இன் முக்கிய கருத்து

**English:**
> All these scripts exploit the **mismatch between what the WAF inspects and what the backend processes**. That mismatch (parser differential) is the root cause of most WAF bypasses. Each script targets a **different protocol layer**:
>
> | Layer | Script | Attack vector |
> |---|---|---|
> | L7 (TLS record) | `fragment_bypass.py`, `padding_bypass.py` | Split / pad ClientHello |
> | L7 (HTTP) | `http_chunked_bypass.py` | Chunked body |
> | L4 (TCP) | `tcp_oob_bypass.py` | URG data |
> | L3 (IP) | `ip_frag_bypass.py` | IP fragments |
> | SNI layer | `sni_tester.py` | Malformed / multi-SNI |

**தமிழ்:**
> இந்த scripts அனைத்தும் **WAF எதை inspect செய்கிறது** மற்றும் **backend எதை process செய்கிறது** என்பதற்கு இடையிலான **mismatch-ஐ** exploit செய்கின்றன. இந்த mismatch (parser differential) தான் பெரும்பாலான WAF bypass-களின் மூல காரணம். ஒவ்வொரு script-ம் வெவ்வேறு **protocol layer-ஐ** target செய்கிறது:
>
> | Layer | Script | Attack vector |
> |---|---|---|
> | L7 (TLS record) | `fragment_bypass.py`, `padding_bypass.py` | ClientHello-ஐ பிரி / pad செய் |
> | L7 (HTTP) | `http_chunked_bypass.py` | Chunked body |
> | L4 (TCP) | `tcp_oob_bypass.py` | URG data |
> | L3 (IP) | `ip_frag_bypass.py` | IP fragments |
> | SNI layer | `sni_tester.py` | Malformed / multi-SNI |

---

### ⚙️ Shared output meanings / பொதுவான output அர்த்தங்கள்

| Output | English | தமிழ் |
|---|---|---|
| `TLS_HANDSHAKE` | Server accepted the ClientHello | Server ClientHello-ஐ ஏற்றது |
| `TLS_ALERT` | Server sent a TLS alert (rejected) | Server TLS alert அனுப்பியது (reject) |
| `TCP_RST` | Connection reset — actively blocked | Connection reset — தீவிரமாக block |
| `NO_RESPONSE` | Timeout / silent drop | Timeout / silently drop |
| `CONN_CLOSED` | Server closed without data | Server data இல்லாமல் மூடியது |

---

### 📋 Quick parameter reference / விரைவு parameter குறிப்பு

**English:**
```bash
# ── Safest first (no sudo) ──
python3 sni_tester.py         -t <target> -m basic
python3 padding_bypass.py     -t <target> -s example.com -z 20000
python3 fragment_bypass.py    -t <target> -s 20000 -m tls_record
python3 http_chunked_bypass.py -t <target> -H example.com -s 20000 -c 1000

# ── Raw socket / sudo required ──
sudo python3 ip_frag_bypass.py  -t <target> -s 5000 -f 8
sudo python3 tcp_oob_bypass.py  -t <target> -H example.com -m tls
```

**தமிழ்:**
```bash
# ── முதலில் பாதுகாப்பானவை (sudo தேவையில்லை) ──
python3 sni_tester.py         -t <target> -m basic
python3 padding_bypass.py     -t <target> -s example.com -z 20000
python3 fragment_bypass.py    -t <target> -s 20000 -m tls_record
python3 http_chunked_bypass.py -t <target> -H example.com -s 20000 -c 1000

# ── Raw socket / sudo தேவை ──
sudo python3 ip_frag_bypass.py  -t <target> -s 5000 -f 8
sudo python3 tcp_oob_bypass.py  -t <target> -H example.com -m tls
```

---

### 🛡️ Recommendations / பரிந்துரைகள்

**English:**
1. **Authorized scopes only** — get written permission before testing.
2. Run `ip_frag_bypass.py` and `tcp_oob_bypass.py` **only on your own infrastructure** (they require `sudo` and craft raw packets).
3. Use `sni_tester.py` and `padding_bypass.py` first — they are the **safest** (no raw sockets, no OS-level tricks).
4. Document results — each script's response **tells you which layer the WAF is weak on**.
5. If `TLS_HANDSHAKE` is returned for any bypass variant → **report it as a WAF gap** and verify whether the backend actually processed it.

**தமிழ்:**
1. **அனுமதிக்கப்பட்ட scope-ல் மட்டும்** — சோதனைக்கு முன் எழுத்துப்பூர்வ அனுமதி பெறவும்.
2. `ip_frag_bypass.py` மற்றும் `tcp_oob_bypass.py` **உங்கள் சொந்த infrastructure-ல் மட்டும்** இயக்கவும் (இவை `sudo` மற்றும் raw packets தேவை).
3. முதலில் `sni_tester.py` மற்றும் `padding_bypass.py` பயன்படுத்தவும் — இவை **மிகவும் பாதுகாப்பானவை** (raw sockets இல்லை).
4. Results-ஐ document செய்யவும் — ஒவ்வொரு script-இன் response-ம் **WAF எந்த layer-ல் பலவீனமாக உள்ளது** என்பதை சொல்லும்.
5. ஏதேனும் bypass variant-க்கு `TLS_HANDSHAKE` வந்தால் → அதை **WAF gap** ஆக report செய்து, backend அதை process செய்ததா என்பதை சரிபார்க்கவும்.

---

> ✅ **Remember:** A bypass only "works" if the **backend** actually processed the request — a `TLS_HANDSHAKE` or `200 OK` proves it. A `TLS_ALERT` means the request *reached* the backend but was rejected at the application layer (still a WAF gap, but different severity).
>
> ✅ **நினைவில்:** **Backend** உண்மையில் request-ஐ process செய்தால் மட்டுமே bypass "வெற்றி". `TLS_HANDSHAKE` அல்லது `200 OK` அதை நிரூபிக்கும். `TLS_ALERT` என்பது request backend-ஐ சேர்ந்தது ஆனால் app-layer-ல் reject ஆனது (இது WAF gap தான், ஆனால் வேறு severity).
