# ICS Sensor Anomaly Detector

Generates one minute of synthetic reactor telemetry and evaluates an Isolation Forest.

```bash
pip install -r requirements.txt
python generate_data.py --samples 1000 --seed 42 --test-start 700
python detector.py --data data/ics_sensor_data.csv --results results
```

## Reproducibility

`--seed` controls NumPy's generated normal process. Attack intervals are derived from `--test-start`, so the replay, flatline, and command-injection scenarios remain inside the held-out segment.

The 1000-row CSV uses these columns:

- `timestamp`: UTC-naive one-minute ISO timestamps
- `temperature`, `pressure`, `flow_rate`, `pH`, `valve_position`: process readings
- `label`: 0 for normal and 1 for injected attack
- `scenario`: `normal`, `pressure_flatline`, `command_injection`, or `temperature_replay`

## Evaluation method

Rows are sorted by timestamp and split 70/30. The model fits only normal rows in the first 70%. It is not fitted with test labels or test observations. Metrics and the confusion matrix describe the final 30% only.
