# SCADA Modbus TCP Analyzer

Generates a deterministic Modbus TCP packet stream, validates and parses each ADU, applies detection rules, and writes JSON/CSV results.

```bash
python modbus_analyzer.py --packets 200 --seed 7 --results results
```

## Detection rules

- Unknown source communicating with a PLC
- Unauthorised write
- Dangerous function code
- More than 15 unique register reads from one source in a rolling 60-second window
- Extreme or zero write values

This is a teaching implementation; it does not capture or inspect live Ethernet traffic.
