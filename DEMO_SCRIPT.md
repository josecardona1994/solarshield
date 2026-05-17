# SolarShield — Demo Script (7 minutes)

## Before you start
1. Run `start.bat`
2. Open browser at `http://localhost:5001`
3. Have this script visible on your phone

---

## Minute 0:30 — Dashboard (context setting)
- Show the dashboard
- Say: "This is SolarShield — a layered detection system built around the SolarWinds SUNBURST attack of 2020. The attack compromised 18,000 organisations including the US Treasury and Pentagon."
- Point to the 3 modules and explain each one briefly

---

## Minute 1:30 — Module 1: Build Integrity Monitor
- Click **Build Integrity** in the navbar
- Show the 3 DLL files — all GREEN (CLEAN)
- Say: "SUNSPOT malware injected a backdoor into SolarWinds.Orion.Core.BusinessLayer.dll during the build process. Each DLL here is protected by a SHA-256 hash signed with HMAC — any modification is immediately detected."
- Click **Simulate SUNBURST Injection**
- Watch the DLL flip to RED (COMPROMISED)
- Say: "The hash mismatch is detected instantly. In the real attack, this went undetected for 9 months because there was no integrity monitoring."
- Click **Reset to Clean State**

---

## Minute 3:00 — Module 2: DNS Beaconing Analyzer
- Click **DNS Analyzer** in the navbar
- Click **Load Clean Traffic**
- Show the chart — random intervals, no pattern, verdict CLEAN
- Say: "Normal DNS traffic is irregular and unpredictable."
- Click **Load SUNBURST Traffic**
- Show the RED bars in the chart
- Say: "SUNBURST beaconed to avsvmcloud.com every ~30 seconds using encoded subdomains to exfiltrate system info and receive commands. Our statistical analyzer detects the regular interval pattern — a classic C2 signature."
- Point to the Beacon Score and C2 domains detected

---

## Minute 5:00 — Module 3: IOC Intelligence Engine
- Click **IOC Engine** in the navbar
- Say: "The third layer is threat intelligence — 27 real Indicators of Compromise from CISA, FireEye, and Microsoft, all published after the SolarWinds breach."
- Click the **avsvmcloud.com** quick button → show MALICIOUS verdict
- Click the **13.59.205.66** quick button → show MALICIOUS (C2 server IP)
- Click the **SUNBURST hash** quick button → show MALICIOUS (actual DLL hash)
- Click the **google.com** quick button → show CLEAN
- Say: "Any network request or file can be screened in real time."

---

## Minute 6:30 — Wrap up
- Go back to **Dashboard**
- Say: "SolarShield demonstrates a Zero Trust supply chain approach: verify every build artifact cryptographically, detect C2 patterns in DNS, and screen all indicators against real threat intelligence. These three layers together would have flagged the SolarWinds attack within hours, not 9 months."

---

## Q&A prep
- **"Why SHA-256 + HMAC and not just SHA-256?"** — SHA-256 alone can be recalculated by an attacker who also updates the baseline. HMAC requires a secret key, so an attacker can't forge a valid signature.
- **"Is the DNS detection real-time?"** — Yes, it processes live log streams. In production you'd connect it to your DNS resolver logs.
- **"What's the MITRE ATT&CK mapping?"** — T1195.002 (Supply Chain Compromise), T1071.004 (DNS C2), T1553.002 (Code Signing).
- **"Why wasn't this in place at SolarWinds?"** — They had code signing but no build-time integrity monitoring and no DNS anomaly detection. SUNSPOT specifically targeted the build server, not the final binary.
