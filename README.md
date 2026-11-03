# ICS / OT Cybersecurity Portfolio

I built these tools to explore a question that genuinely interests me: what does a cyberattack on an industrial plant actually look like from a data perspective, and can we catch it automatically?

My background is in Chemical Engineering, so I've spent time around the kinds of systems these projects target, such as reactors, control valves, treatment plants, process sensors. When I pivoted into cybersecurity, ICS/OT security felt like the most natural place to focus. Most people coming into this field haven't stood next to a PLC or run a HAZOP but I have, and that shapes how I think about these problems.

These are three Python projects covering anomaly detection, protocol analysis, and vulnerability intelligence for industrial environments.

---

## Projects

| S/N | Project | Technique | Key Skills |
|---|---------|-----------|------------|
| [1](project1_anomaly_detector/) | **ICS Sensor Anomaly Detector** | Unsupervised ML (Isolation Forest) | scikit-learn, anomaly detection, pandas |
| [2](project2_scada_analyzer/) | **SCADA Modbus Protocol Analyzer** | Rule-based IDS, packet parsing | Network protocols, Modbus TCP, struct |
| [3](project3_threat_dashboard/) | **ICS Threat Intelligence Dashboard** | CVE scoring, API integration | NVD API, risk modelling, HTML reporting |

---

## Why these three projects

**Project 1** came from a simple observation: most ICS anomaly detection research assumes you have labelled attack data to train on. In the real world, you almost never do. So I wanted to try an unsupervised approach: Isolation Forest that learns what "normal" looks like and flags deviations. The simulated sensor data (temperature, pressure, flow rate, pH, valve position) mirrors what you'd actually monitor in a chemical process.

**Project 2** is about Modbus TCP, which is arguably the most dangerous protocol in the OT world right now, designed in 1979 with zero authentication or encryption, still running in thousands of facilities. I built a packet parser and rule-based detector from scratch using Python's struct module. No external Modbus library because I wanted to understand the protocol at the byte level.

**Project 3** is more practical: a tool that pulls CVE data from the NIST NVD API for the major ICS vendors (Siemens, Schneider Electric, Rockwell, Honeywell, ABB) and applies a risk scoring model tuned for OT environments. Standard CVSS scores underweight availability impact and network accessibility in ways that matter a lot more in industrial settings than in IT.

---

## Attack scenarios covered

- Sensor flatline spoofing: attacker replays a constant value to hide a real process change (Stuxnet-style)
- Unauthorised PLC write commands: valve forced open remotely (mirrors TRITON/TRISIS)
- Replay attacks: recycling old sensor readings to mask current plant state
- Modbus reconnaissance: sequential register scanning from an unknown host
- Safety boundary manipulation: writing extreme values to low-address registers
- Unknown device communication with PLCs

---

## Quickstart

```bash
git clone https://github.com/ejembizion-ctrl/ics-cybersecurity-portfolio
cd ics-cybersecurity-portfolio

# Project 1: Anomaly Detector
cd project1_anomaly_detector
pip install -r requirements.txt
python generate_data.py && python detector.py

# Project 2: SCADA Analyzer
cd ../project2_scada_analyzer
python modbus_analyzer.py

# Project 3: Threat Dashboard
cd ../project3_threat_dashboard
pip install -r requirements.txt
python threat_dashboard.py --offline   # or without --offline for live NVD data
```

---

## References

- NIST SP 800-82 Rev 3: Guide to OT Security
- ICS-CERT / CISA ICS Advisories
- Dragos Year in Review: OT Cybersecurity
- E-ISAC / Idaho National Laboratory ICS threat reports
- Liu et al. (2008): Isolation Forest (IEEE ICDM)
