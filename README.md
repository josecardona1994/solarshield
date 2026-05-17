# SolarShield

**Layered supply chain attack detection — built around the SolarWinds SUNBURST incident (2020)**

IT5011 – Emerging Technologies in Cyber Security · Assessment 3 (2026)

---

## What it detects

| Module | Technique | SolarWinds vector |
|--------|-----------|-------------------|
| Build Integrity Monitor | SHA-256 + HMAC chain of trust | SUNSPOT DLL injection |
| DNS Beaconing Analyzer | Statistical interval anomaly detection | SUNBURST C2 via avsvmcloud.com |
| IOC Intelligence Engine | Real-time indicator matching | 27 IOCs from CISA/FireEye/Microsoft |

---

## Quick start

```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app/app.py
```

Open `http://localhost:5001`

---

## Demo flow

See `DEMO_SCRIPT.md` for the full 7-minute walkthrough.

---

## IOC Sources

- CISA Advisory AA20-352A
- FireEye UNC2452 Threat Report
- Microsoft MSTIC SolarWinds Analysis
- CrowdStrike SUNSPOT Malware Report
