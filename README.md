# ICS / OT Cybersecurity Portfolio

Three educational Python projects for analysing industrial-control-system telemetry, Modbus traffic, and NVD vulnerability data.

## Project structure

| Project | Purpose | Run from |
|---|---|---|
| [project1_anomaly_detector](project1_anomaly_detector/) | Chronological sensor anomaly detection | `project1_anomaly_detector/` |
| [project2_scada_analyzer](project2_scada_analyzer/) | Modbus TCP parsing and rule detection | `project2_scada_analyzer/` |
| [project3_threat_dashboard](project3_threat_dashboard/) | NVD enrichment and ICS risk reporting | `project3_threat_dashboard/` |

## Quick start

Create and activate a virtual environment, then install the shared requirements:

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate
pip install -r requirements.txt
```

Run each project from its own directory so relative input and output paths are predictable:

```bash
cd project1_anomaly_detector
python generate_data.py --seed 42 --test-start 700 --output data/ics_sensor_data.csv
python detector.py --data data/ics_sensor_data.csv --results results

cd ../project2_scada_analyzer
python modbus_analyzer.py --packets 200 --seed 7 --results results

cd ../project3_threat_dashboard
python threat_dashboard.py --offline
# Remove --offline to query NVD.
```

## Tests

```bash
pytest -q
```

## Data and model notes

- Synthetic sensor data is documented in [project1_anomaly_detector/README.md](project1_anomaly_detector/README.md).
- Project 1 uses a chronological holdout: the first 70% is used for training and the final 30% is held out. Only normal-labelled rows in the training segment fit the scaler and Isolation Forest.
- The attack labels describe synthetic scenarios, not validated real incidents.
- Project 2 is a packet-simulation and rule-based demonstration, not a production IDS.
- Project 3 is an experimental prioritisation aid. Its risk formula is not a vendor, CISA, or NIST score.

## Requirements

Python 3.10 or newer is recommended. See `requirements.txt`.

## Research documentation

- [Research methodology and limitations](RESEARCH.md)
- [Synthetic and vulnerability data provenance](DATA_PROVENANCE.md)
