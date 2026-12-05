# 📘 TLS/WAF Advanced Testing Toolkit — README

> ⚠️ **DISCLAIMER / மறுப்பு:**  
> These tools are for **authorized security testing and penetration testing only**.  
> இந்தக் கருவிகள் **அதிகாரம் பெற்ற பாதுகாப்பு சோதனை (Security Testing) மற்றும் ஊடுருவல் சோதனை (Penetration Testing)** நடவடிக்கைகளுக்கு மட்டுமே.  
> Unauthorized use against any system you do not own or have written permission to test is **illegal**.  
> உங்களுக்கு சொந்தமில்லாத அல்லது எழுத்துப்பூர்வ அனுமதி இல்லாத எந்த அமைப்பின் மீதும் அனுமதியின்றி பயன்படுத்துவது **சட்டவிரோதம்**.

---

## 📂 Toolkit Overview / கருவித்தொகுப்பு மேலோட்டம்

This toolkit contains **4 Python scripts** that test TLS-layer behaviors of WAFs and ADFS (Active Directory Federation Services) servers.  
இந்தத் தொகுப்பில் **4 Python ஸ்கிரிப்ட்கள்** உள்ளன — இவை WAF மற்றும் ADFS சர்வர்களின் **TLS அடுக்கு (TLS layer) நடத்தையை** சோதிக்கின்றன.

| # | Script | Purpose (EN) | நோக்கம் (தமிழ்) |
|---|--------|--------------|------------------|
| 1 | `alpn_tester_v2.py` | Test ALPN token parsing in TLS ClientHello | TLS ClientHello-ல் ALPN token parsing-ஐ சோதிக்கும் |
| 2 | `cipher_advanced_tester.py` | Test cipher suite attacks (NULL, weak, flooding) | Cipher suite தாக்குதல்களை சோதிக்கும் |
| 3 | `ja3_alpn_confusion.py` | Spoof Chrome JA3 + ALPN/HTTP protocol confusion | Chrome JA3 spoof + ALPN/HTTP protocol confusion |
| 4 | `session_id_tester.py` | Test oversized/malformed TLS Session IDs | மிகைப்படுத்தப்பட்ட/தவறான TLS Session ID-களை சோதிக்கும் |

---

## ⚙️ Common Prerequisites / பொதுவான முன்தேவைகள்

### Both languages — English:
- **Python 3.7+**
- **Linux/macOS** recommended (raw socket access)
- `sudo` / root privileges (needed to craft raw TLS packets on some systems)
- Script 3 requires `curl_cffi`:
  ```bash
  pip install curl_cffi
  ```

### தமிழ்:
- **Python 3.7 அல்லது அதற்கு மேல்**
- **Linux/macOS** பரிந்துரைக்கப்படுகிறது (raw socket access-க்கு)
- `sudo` / root அனுமதி தேவை (சில கணினிகளில் raw TLS packet அனுப்ப)
- 3-வது ஸ்கிரிப்டுக்கு `curl_cffi` தேவை:
  ```bash
  pip install curl_cffi
  ```

---

## 1️⃣ `alpn_tester_v2.py` — ALPN Tester v2

### 📖 Purpose / நோக்கம்
**EN:** Crafts a TLS ClientHello with **custom, malformed, overlong, or injected ALPN tokens** to observe how a WAF/ADFS parses and responds. ALPN (Application-Layer Protocol Negotiation) is where clients advertise `h2`, `http/1.1`, etc.

**தமிழ்:** WAF/ADFS எவ்வாறு ALPN token-களை parse செய்கிறது என்பதை கவனிக்க, **தனிப்பயன் (custom), தவறான (malformed), நீண்ட (overlong), அல்லது ஊசி செலுத்தப்பட்ட (injected)** ALPN token-களுடன் TLS ClientHello-ஐ உருவாக்குகிறது. ALPN என்பது client `h2`, `http/1.1` போன்ற protocol-களை அறிவிக்கும் இடம்.

### 🔧 Python modules used / பயன்படுத்தப்படும் Python தொகுதிகள்
```python
socket, struct, os, time, argparse, sys
```

### 🎯 Test categories / சோதனை வகைகள்
- **Baseline**: `h2`, `http/1.1`, both
- **Legacy**: `spdy/3`, `spdy/2`, `http/1.0`, `h2c`
- **Edge cases**: empty token, unknown proto, duplicates, `adfs`/`SAML`
- **Malformed/bypass**: overlong (255×`A`), CRLF injection, null-byte mid/end, Unicode
- **DoS/flooding**: 100×`h2`, 50×duplicates

### ⌨️ Command parameters / கட்டளை அளவுருக்கள்

| Flag | Long | Default | Description (EN) | விளக்கம் (தமிழ்) |
|------|------|---------|------------------|--------------------|
| `-t` | `--target` | **required** | Target IP/hostname | இலக்கு IP / hostname |
| `-p` | `--port` | `443` | Target port | இலக்கு port |
| `-H` | `--host` | `adfs.spacex.com` | SNI hostname | SNI hostname |
| `-a` | `--alpn` | *(none)* | Custom ALPN tokens, comma-separated | தனிப்பயன் ALPN token-கள், கமாவால் பிரிக்கப்பட்டது |

### 💡 Examples / எடுத்துக்காட்டுகள்

```bash
# Run the full predefined test suite
sudo python3 alpn_tester_v2.py -t 10.0.0.5 -H adfs.example.com

# Test custom ALPN tokens only
sudo python3 alpn_tester_v2.py -t 10.0.0.5 -H adfs.example.com -a "h2,http/1.1,custom"
```

### 🔍 How to read results / முடிவுகளை எவ்வாறு படிப்பது
| Result | Meaning (EN) | பொருள் (தமிழ்) |
|--------|--------------|----------------|
| `TLS_HANDSHAKE` | Accepted — ServerHello received | ஏற்கப்பட்டது — ServerHello வந்தது |
| `TLS_ALERT` | Server rejected with alert | சர்வர் alert-உடன் நிராகரித்தது |
| `TCP_RST` | WAF actively blocked the packet | WAF தீவிரமாகத் தடுத்தது |
| `NO_RESPONSE` | Timeout / possible DoS | Timeout / DoS சாத்தியம் |
| `CONN_CLOSED` | Connection dropped | இணைப்பு துண்டிக்கப்பட்டது |

---

## 2️⃣ `cipher_advanced_tester.py` — Advanced Cipher Suite Tester

### 📖 Purpose / நோக்கம்
**EN:** Sends a ClientHello with deliberately crafted **cipher suite lists** — NULL ciphers, weak legacy ciphers, malformed byte lengths, GREASE values, and flooding — to test WAF cipher parser robustness and detect downgrade/DoS issues.

**தமிழ்:** வேண்டுமென்றே உருவாக்கப்பட்ட **cipher suite list**-உடன் ClientHello அனுப்புகிறது — NULL cipher, பலவீனமான பழைய cipher, தவறான byte length, GREASE மதிப்புகள் மற்றும் flooding — WAF-ன் cipher parser வலிமையை சோதிக்கவும், downgrade/DoS பிரச்சினைகளை கண்டறியவும்.

### 🔧 Python modules used / பயன்படுத்தப்படும் Python தொகுதிகள்
```python
socket, struct, os, time, argparse, sys
```

### 🎯 Test categories / சோதனை வகைகள்
1. **Baseline** — valid modern ciphers
2. **NULL ciphers** — no encryption
3. **Weak ciphers** — RC4, 3DES
4. **Downgrade** — TLS 1.0 / 1.1
5. **Malformed length** — odd byte count → parser desync
6. **Invalid/random** — `0xFFFF`, `0x9999`
7. **GREASE** — `0x0a0a`, `0x1a1a` (Chrome parser probe)
8. **Cipher flooding** — 1000 & 5000 entries

### ⌨️ Command parameters / கட்டளை அளவுருக்கள்

| Flag | Long | Default | Description (EN) | விளக்கம் (தமிழ்) |
|------|------|---------|------------------|--------------------|
| `-t` | `--target` | **required** | Target IP/hostname | இலக்கு IP / hostname |
| `-p` | `--port` | `443` | Target port | இலக்கு port |
| `-H` | `--host` | `adfs.spacex.com` | SNI hostname | SNI hostname |

### 💡 Examples / எடுத்துக்காட்டுகள்

```bash
sudo python3 cipher_advanced_tester.py -t 10.0.0.5 -H adfs.example.com
sudo python3 cipher_advanced_tester.py -t 10.0.0.5 -p 8443 -H adfs.example.com
```

### 🔍 How to read results / முடிவுகளை எவ்வாறு படிப்பது
Same response codes as Script 1 (TLS_HANDSHAKE / TLS_ALERT / TCP_RST / NO_RESPONSE).  
`Accepted in X.XXs` shows how long the server took — useful for spotting slow parsing under flood.  
`Accepted in X.XXs` சர்வர் எவ்வளவு நேரம் எடுத்தது என்பதைக் காட்டுகிறது — flood-ல் மெதுவான parsing-ஐ கண்டறிய உதவும்.

---

## 3️⃣ `ja3_alpn_confusion.py` — JA3 + ALPN/Protocol Confusion Tester

### 📖 Purpose / நோக்கம்
**EN:** Uses a **real Chrome TLS fingerprint (JA3)** via `curl_cffi`, then deliberately mismatches the **ALPN** (TLS layer) against the **HTTP payload version** (L7). This tests whether the WAF is inspecting ALPN, HTTP, or both — and whether a mismatch lets the request reach ADFS.

**தமிழ்:** `curl_cffi` மூலம் **உண்மையான Chrome TLS fingerprint (JA3)**-ஐ பயன்படுத்தி, **ALPN** (TLS layer) மற்றும் **HTTP payload version** (L7) இரண்டையும் வேண்டுமென்றே பொருத்தமின்மை ஆக்குகிறது. WAF ALPN-ஐ மட்டுமா, HTTP-ஐ மட்டுமா, அல்லது இரண்டையுமா பரிசோதிக்கிறது என்பதை சோதிக்கிறது — மேலும் mismatch ஆனது request-ஐ ADFS-க்கு அனுப்ப அனுமதிக்கிறதா என்பதை சோதிக்கிறது.

### 🔧 Python modules used / பயன்படுத்தப்படும் Python தொகுதிகள்
```python
argparse, sys, curl_cffi.requests
```
> ⚠️ **Requires:** `pip install curl_cffi`

### 🎯 Test cases / சோதனை நிலைகள்
| # | Test Name (EN) | ALPN | HTTP Payload |
|---|----------------|------|--------------|
| 1 | Baseline | `h2` | HTTP/2 |
| 2 | Protocol Confusion | `h2` | HTTP/1.1 |
| 3 | Reverse Confusion | `http/1.1` | HTTP/2 |
| 4 | h2c Bypass | `h2c` | HTTP/1.1 |
| 5 | Custom Malformed | `foo,bar` | HTTP/1.1 |

### ⌨️ Command parameters / கட்டளை அளவுருக்கள்

| Flag | Long | Default | Description (EN) | விளக்கம் (தமிழ்) |
|------|------|---------|------------------|--------------------|
| `-t` | `--target` | **required** | Target IP | இலக்கு IP |
| `-H` | `--host` | `adfs.spacex.com` | SNI / Host | SNI / Host |
| `-p` | `--port` | `443` | Target port | இலக்கு port |

### 💡 Examples / எடுத்துக்காட்டுகள்

```bash
python3 ja3_alpn_confusion.py -t 10.0.0.5 -H adfs.example.com
python3 ja3_alpn_confusion.py -t 10.0.0.5 -H adfs.example.com -p 8443
```

### 🔍 How to read results / முடிவுகளை எவ்வாறு படிப்பது
| HTTP Status | Meaning (EN) | பொருள் (தமிழ்) |
|-------------|--------------|----------------|
| `200/400/401/500` | 🎉 Reached ADFS — WAF bypassed | ADFS-ஐ சென்றடைந்தது — WAF bypass |
| `403` | ❌ WAF blocked | WAF தடுத்தது |
| Exception | RST / TLS handshake failed | RST / TLS handshake தோல்வி |

---

## 4️⃣ `session_id_tester.py` — TLS Session ID Tester

### 📖 Purpose / நோக்கம்
**EN:** Tests how WAF/ADFS handles **oversized, null-filled, and length-mismatched Session IDs** in the ClientHello. Session ID is a variable-length field; a length field mismatch can desync parsers and potentially bypass TLS inspection.

**தமிழ்:** ClientHello-ல் உள்ள **மிகைப்படுத்தப்பட்ட (oversized), null நிரப்பப்பட்ட (null-filled), மற்றும் length-பொருத்தமில்லாத (length-mismatched) Session ID**-களை WAF/ADFS எவ்வாறு கையாள்கிறது என்பதை சோதிக்கிறது. Session ID என்பது மாறும் நீளம் கொண்ட field; length field-ல் முரண்பாடு இருந்தால் parser desync ஏற்பட்டு TLS inspection bypass ஆகலாம்.

### 🔧 Python modules used / பயன்படுத்தப்படும் Python தொகுதிகள்
```python
socket, struct, os, time, argparse, sys
```

### 🎯 Test categories / சோதனை வகைகள்
- **Baseline**: normal 32-byte random SID
- **Length edge cases**: empty (`0`), one byte
- **Oversized**: 100, 255, 1024 bytes (buffer tests)
- **Null**: 32×`\x00`, 255×`\x00`
- **Malformed length**: 32 bytes declared as `0` or `255`; 100 bytes declared as `32`

### ⌨️ Command parameters / கட்டளை அளவுருக்கள்

| Flag | Long | Default | Description (EN) | விளக்கம் (தமிழ்) |
|------|------|---------|------------------|--------------------|
| `-t` | `--target` | **required** | Target IP/hostname | இலக்கு IP / hostname |
| `-p` | `--port` | `443` | Target port | இலக்கு port |
| `-H` | `--host` | `adfs.spacex.com` | SNI hostname | SNI hostname |

### 💡 Examples / எடுத்துக்காட்டுகள்

```bash
sudo python3 session_id_tester.py -t 10.0.0.5 -H adfs.example.com
sudo python3 session_id_tester.py -t 10.0.0.5 -p 8443 -H adfs.example.com
```

### 🔍 How to read results / முடிவுகளை எவ்வாறு படிப்பது
Same as Scripts 1 & 2 — watch especially for:  
`TLS_HANDSHAKE` on `mismatch_*` rows = **parser desync accepted** (strong finding).  
`mismatch_*` வரிசைகளில் `TLS_HANDSHAKE` வந்தால் = **parser desync ஏற்கப்பட்டது** (முக்கியமான கண்டுபிடிப்பு).

---

## 📊 Quick Reference Table / விரைவு குறிப்பு அட்டவணை

| Script | `-t` | `-p` | `-H` | Extra flag | Requires `sudo` | Requires `curl_cffi` |
|--------|:----:|:----:|:----:|:-----------|:---------------:|:--------------------:|
| `alpn_tester_v2.py` | ✅ | ✅ | ✅ | `-a` (custom ALPN) | ✅ | ❌ |
| `cipher_advanced_tester.py` | ✅ | ✅ | ✅ | — | ✅ | ❌ |
| `ja3_alpn_confusion.py` | ✅ | ✅ | ✅ | — | ❌ | ✅ |
| `session_id_tester.py` | ✅ | ✅ | ✅ | — | ✅ | ❌ |

---

## 🛡️ Responsible Testing Workflow / பொறுப்பான சோதனை பணிப்பாய்வு

### EN
1. Always get **written authorization** before testing.
2. Define a **scope** (specific IPs, domains, ports).
3. Start with **baseline tests** (`normal_h2`, `baseline`) — confirm normal TLS works first.
4. Run **one script at a time**, and **one test case at a time** where possible.
5. Watch for `NO_RESPONSE` / `TCP_RST` — these indicate active blocking; don't hammer the target.
6. The 0.4-second inter-test sleep is intentional — do **not** remove it.
7. Report findings responsibly (usually within 30–90 days private disclosure).

### தமிழ்
1. சோதனைக்கு முன் **எழுத்துப்பூர்வ அனுமதி** பெறுங்கள்.
2. **சோதனை வரம்பை (scope)** வரையறுக்கவும் (குறிப்பிட்ட IP, domain, port).
3. **Baseline test-களுடன்** தொடங்குங்கள் (`normal_h2`, `baseline`) — சாதாரண TLS வேலை செய்கிறதா என்பதை முதலில் உறுதிப்படுத்துங்கள்.
4. **ஒரு ஸ்கிரிப்ட் ஒரு நேரத்தில்**, முடிந்தவரை **ஒரு test case ஒரு நேரத்தில்** இயக்கவும்.
5. `NO_RESPONSE` / `TCP_RST` வந்தால் — active blocking நடக்கிறது; இலக்கை அடிக்கடி தாக்க வேண்டாம்.
6. 0.4-வினாடி இடைவெளி வேண்டுமென்றே வைக்கப்பட்டது — **அதை நீக்க வேண்டாம்**.
7. கண்டுபிடிப்புகளை பொறுப்பாக தெரிவிக்கவும் (பொதுவாக 30–90 நாட்கள் தனியுரிமை வெளியீடு).

---

## 🧭 Suggested Learning Path / பரிந்துரைக்கப்பட்ட கற்றல் பாதை

### EN
```
Baseline TLS handshake
    ↓
session_id_tester.py  →  (understand size/length handling)
    ↓
cipher_advanced_tester.py  →  (understand cipher parsing)
    ↓
alpn_tester_v2.py  →  (understand ALPN parsing)
    ↓
ja3_alpn_confusion.py  →  (understand L7 protocol consistency)
```

### தமிழ்
```
சாதாரண TLS handshake
    ↓
session_id_tester.py  →  (அளவு/நீளம் கையாளுதலை புரிந்துகொள்ள)
    ↓
cipher_advanced_tester.py  →  (cipher parsing-ஐ புரிந்துகொள்ள)
    ↓
alpn_tester_v2.py  →  (ALPN parsing-ஐ புரிந்துகொள்ள)
    ↓
ja3_alpn_confusion.py  →  (L7 protocol ஒற்றுமையை புரிந்துகொள்ள)
```

---

## 🏷️ Version & License / பதிப்பு & உரிமம்

**Version:** v2 (ALPN script) / v1 (others)  
**License:** For authorized security testing only. No warranty.  
**உரிமம்:** அதிகாரம் பெற்ற பாதுகாப்பு சோதனைக்கு மட்டும். உத்தரவாதம் இல்லை.

---

*Last updated: 2026*
