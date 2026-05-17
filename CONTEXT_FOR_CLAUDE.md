# CONTEXT FOR CLAUDE — Demo Day

## Student
Name: Jose
GitHub: josecardona1994
Email: josearistidescardona@gmail.com

---

## DEMO 1 — AegisPay (morning class)
GitHub: github.com/josecardona1994/aegispay
Server: python app/app.py (port 5000)
Demo user: maria.santos / Demo2026!

Network topology:
- PC/laptop (Flask server): 192.168.137.15
- Hotspot SSID: Aegisdemo, BSSID: 26:13:33:1f:10:01
- iPhone: 192.168.137.254 (MAC: 9e:ec:ea:1b:f7:d1)
- Kali VM: 192.168.137.x, interface eth0

Start server:
  cd aegispay
  venv\Scripts\activate
  python app/app.py

Before attack on Kali:
  echo 1 | sudo tee /proc/sys/net/ipv4/ip_forward

Attack commands (2 Kali terminals):
  Terminal 1: sudo arpspoof -i eth0 -t 192.168.137.254 192.168.137.15
  Terminal 2: sudo arpspoof -i eth0 -t 192.168.137.15 192.168.137.254

If trust score not changing:
  - Check iPhone IP: Settings > WiFi > Aegisdemo
  - Update aegispay_baseline.json with correct iPhone IP
  - Restart: python monitor.py

---

## DEMO 2 — SolarShield (afternoon class)
GitHub: github.com/josecardona1994/solarshield
Server: python app/app.py (port 5001)
URL: http://localhost:5001

Start server:
  cd solarshield
  venv\Scripts\activate
  python app/app.py

Module 1 — Build Integrity (http://localhost:5001/integrity):
  Attack: echo SUNBURST_PAYLOAD_INJECTED >> "data/build/SolarWinds.Orion.Core.BusinessLayer.dll"
  Reset:  echo CLEAN > "data/build/SolarWinds.Orion.Core.BusinessLayer.dll"

Module 2 — DNS Analyzer (http://localhost:5001/dns):
  CMD: curl http://localhost:5001/api/dns/attack
  Then click "Load SUNBURST Traffic" in browser

Module 3 — IOC Engine (http://localhost:5001/ioc):
  curl -s -X POST http://localhost:5001/api/ioc/check -H "Content-Type: application/json" -d "{\"value\":\"avsvmcloud.com\"}"
  curl -s -X POST http://localhost:5001/api/ioc/check -H "Content-Type: application/json" -d "{\"value\":\"13.59.205.66\"}"
  curl -s -X POST http://localhost:5001/api/ioc/check -H "Content-Type: application/json" -d "{\"value\":\"google.com\"}"

MITRE ATT&CK: T1195.002, T1071.004, T1553.002

If SolarShield not starting:
  cd solarshield
  venv\Scripts\activate
  python app/app.py
  Open http://localhost:5001
