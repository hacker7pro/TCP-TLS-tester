# 📡 TCP Low Window Simulator — README (English | தமிழ்)

| English | தமிழ் |
|---------|-------|
| **What it does:** Sends TCP packets with an artificially low receive window (1–64 B) so the server can only send ~1 byte per round — keeping the connection open and the server busy. | **என்ன செய்கிறது:** மிகக் குறைந்த receive window (1–64 B) உடன் TCP பாக்கெட்டுகள் அனுப்பி, சர்வர் ஒவ்வொரு சுற்றிலும் ~1 பைட் மட்டுமே அனுப்பும்படி கட்டுப்படுத்துகிறது. |
| ⚠️ Educational / authorized testing only. | ⚠️ கல்வி / அதிகாரம் பெற்ற சோதனைக்கு மட்டும். |

---

## How It Works | எப்படி வேலை செய்கிறது

| Phase | English | தமிழ் |
|-------|---------|-------|
| 1 | **Handshake** — SYN → SYN-ACK → ACK (low window sent from first SYN) | **Handshake** — SYN → SYN-ACK → ACK (முதல் SYN-லேயே குறைந்த window) |
| 2 | **Data Loop** — send PSH+ACK+payload → wait ACK → repeat | **Data Loop** — PSH+ACK+payload அனுப்பு → ACK காத்திரு → மீண்டும் |
| 3 | **Teardown** — FIN+ACK → FIN → ACK | **Teardown** — FIN+ACK → FIN → ACK |
| Total time | `SEND_DURATION + Σ(RTTs)` | `SEND_DURATION + Σ(RTTs)` |

---

## Requirements | தேவைகள்

| English | தமிழ் |
|---------|-------|
| Python 3.8+, Scapy ≥ 2.5 | Python 3.8+, Scapy ≥ 2.5 |
| `igp_utils.py` in same folder | `igp_utils.py` அதே கோப்புறையில் |
| Root / Administrator | Root / Administrator |

```bash
sudo pip install scapy
sudo python3 tcp_low_window.py
```

---

## Key Config | முக்கிய அமைப்புகள்

| Variable | Default | English | தமிழ் |
|----------|---------|---------|-------|
| `TARGET_IP` | `192.168.1.100` | Target server IP | இலக்கு IP |
| `TARGET_PORT` | `80` | Target port | இலக்கு port |
| `WINDOW_SIZE` | `4` | **Low receive window** (normal 65535+) | **குறைந்த window** |
| `PAYLOAD_TYPE` | `"http"` | `http`, `random_bits`, `random_alpha`, `random_numbers`, `random_alnum`, `pattern`, `hex`, `custom` | Payload வகை |
| `PAYLOAD_SIZE` | `64` | Bytes per packet | பைட்டுகள் / பாக்கெட் |
| `SEND_DURATION` | `10.0` | Sending time budget (s) | அனுப்பும் நேரம் (வி) |
| `INTER_SEND_DELAY` | `0.1` | Pause between sends | அனுப்பும் இடைவெளி |
| `ACK_TIMEOUT` | `5.0` | Max wait for ACK (s) | ACK காத்திருப்பு |
| `VERBOSE` | `True` | Per-packet output | ஒவ்வொரு பாக்கெட் விவரம் |

---

## Payload Types | Payload வகைகள்

| Type | English | தமிழ் |
|------|---------|-------|
| `http` | Full HTTP request | முழு HTTP கோரிக்கை |
| `random_bits` | Random binary `0x00–0xFF` | சீரற்ற பைனரி |
| `random_alpha` | Random A–Z a–z | சீரற்ற எழுத்துக்கள் |
| `random_numbers` | Random 0–9 | சீரற்ற இலக்கங்கள் |
| `random_alnum` | Letters + digits | எழுத்து + இலக்கு |
| `pattern` | Repeating byte pattern | மீளும் வடிவம் |
| `hex` | Hex → bytes | Hex → பைட்டுகள் |
| `custom` | Your own bytes | உங்கள் bytes |

---

## Quick Examples | விரைவு எடுத்துக்காட்டுகள்

**A — HTTP GET, 4-byte window**
```python
WINDOW_SIZE = 4
PAYLOAD_TYPE = "http"
```

**B — Random binary, 1-byte window**
```python
WINDOW_SIZE = 1
PAYLOAD_TYPE = "random_bits"
PAYLOAD_SIZE = 32
```

**C — Custom payload**
```python
PAYLOAD_TYPE = "custom"
PAYLOAD_CUSTOM = b"HELLO\x00\x01\x02"
```

---

## Troubleshooting | சிக்கல் தீர்வு

| Problem | தமிழ் | Fix | தீர்வு |
|---------|-------|-----|--------|
| `Permission denied` | அனுமதி மறுப்பு | Use `sudo` | `sudo` பயன்படுத்து |
| `No SYN-ACK` | SYN-ACK இல்லை | Host down / port closed | சர்வர் down / port மூடப்பட்டது |
| Server sends RST | RST வருகிறது | Set `AUTO_IPTABLES=True` | `AUTO_IPTABLES=True` |
| `igp_utils` missing | module இல்லை | Same folder-ல் வை | அதே கோப்புறையில் வை |

---

## Disclaimer | எச்சரிக்கை

| English | தமிழ் |
|---------|-------|
| Authorized testing only. Small window can hold server resources (Slowloris-style). | அதிகாரம் பெற்ற சோதனைக்கு மட்டும். சிறிய window சர்வர் வளங்களை பிடித்து வைக்கும். |

---
✅ Save as `README.md` next to `tcp_low_window.py`. | `README.md` ஆக சேமிக்கவும்.
