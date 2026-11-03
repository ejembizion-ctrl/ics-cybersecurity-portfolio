# ICS / OT Cybersecurity Research Portfolio

A collection of Python tools demonstrating applied security research for **Industrial Control Systems (ICS) and Operational Technology (OT)** environments.

Built as part of a research interest in critical infrastructure protection, combining a background in **Chemical Engineering** (process systems, HAZOP, control theory) with graduate-level study in **Information Security**.

---

## Projects

| # | Project | Technique | Key Skills |
|---|---------|-----------|------------|
| [1](project1_anomaly_detector/) | **ICS Sensor Anomaly Detector** | Unsupervised ML (Isolation Forest) | scikit-learn, anomaly detection, pandas |
| [2](project2_scada_analyzer/) | **SCADA Modbus Protocol Analyzer** | Rule-based IDS, packet parsing | Network protocols, Modbus TCP, struct |
| [3](project3_threat_dashboard/) | **ICS Threat Intelligence Dashboard** | CVE scoring, API integration | NVD API, risk modelling, HTML reporting |

---

## Research Focus

These projects sit at the intersection of:
- **AI/ML for security** — unsupervised anomaly detection without labelled attack data
- **ICS/OT protocols** — Modbus TCP, the most deployed (and insecure) ICS protocol worldwide
- **Threat intelligence** — automated CVE collection and risk prioritisation for OT environments

The **chemical process perspective** informs the design choices: sensor correlations (temperature ↔ pressure ↔ flow rate), HAZOP-style consequence analysis in risk scoring, and realistic attack scenario modelling (flatline spoofing, replay attacks).

---

## Attack Scenarios Covered

- Sensor value spoofing (Stuxnet-pattern)
- Unauthorised PLC command injection (TRITON/TRISIS-pattern)
- Network replay attacks
- Modbus reconnaissance scanning
- Safety boundary register manipulation
- Unknown device communication with PLCs

---

## Quickstart

```bash
git clone https://github.com/YOUR_USERNAME/ics-cybersecurity-portfolio
cd ics-cybersecurity-portfolio

# Project 1 — Anomaly Detector
cd project1_anomaly_detector
pip install -r requirements.txt
python generate_data.py && python detector.py

# Project 2 — SCADA Analyzer
cd ../project2_scada_analyzer
python modbus_analyzer.py

# Project 3 — Threat Dashboard
cd ../project3_threat_dashboard
pip install -r requirements.txt
python threat_dashboard.py --offline   # or without --offline for live NVD data
```

---

## References

- NIST SP 800-82 Rev 3 — Guide to OT Security
- ICS-CERT / CISA ICS Advisories
- Dragos Year in Review — OT Cybersecurity
- E-ISAC / Idaho National Laboratory ICS threat reports
- Liu et al. (2008) — Isolation Forest (IEEE ICDM)
