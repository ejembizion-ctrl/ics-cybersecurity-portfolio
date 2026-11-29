"""Generate reproducible synthetic ICS sensor data."""

import argparse
import os

import numpy as np
import pandas as pd


FEATURES = ["temperature", "pressure", "flow_rate", "pH", "valve_position"]


def generate_normal_process(n_samples: int = 1000, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    t = np.linspace(0, n_samples / 10, n_samples)
    data = {
        "timestamp": pd.date_range("2024-01-01", periods=n_samples, freq="1min"),
        "temperature": 85.0 + 1.5 * np.sin(0.05 * t) + rng.normal(0, 0.4, n_samples),
        "pressure": 3.2 + 0.1 * np.sin(0.03 * t) + rng.normal(0, 0.02, n_samples),
        "flow_rate": 50.0 + 2.0 * np.sin(0.04 * t) + rng.normal(0, 0.5, n_samples),
        "pH": 7.1 + 0.05 * np.sin(0.02 * t) + rng.normal(0, 0.02, n_samples),
        "valve_position": 40.0 + 1.0 * np.sin(0.06 * t) + rng.normal(0, 0.3, n_samples),
    }
    df = pd.DataFrame(data)
    df["label"] = 0
    df["scenario"] = "normal"
    return df


def inject_anomalies(df: pd.DataFrame, test_start: int = 700) -> pd.DataFrame:
    """Inject three scenarios only in the chronological test segment."""
    if test_start < 0 or test_start >= len(df):
        raise ValueError("test_start must identify an observation inside the data")

    result = df.copy()
    flatline = slice(test_start + 20, test_start + 71)
    command = slice(test_start + 100, test_start + 131)
    replay = slice(test_start + 200, test_start + 251)
    replay_source = slice(test_start - 100, test_start - 49)

    if replay.stop > len(result):
        raise ValueError("Data must contain a complete test scenario window")

    result.loc[flatline, "pressure"] = 3.2
    result.loc[flatline, "label"] = 1
    result.loc[flatline, "scenario"] = "pressure_flatline"

    result.loc[command, "valve_position"] = 95.0
    result.loc[command, "flow_rate"] = result.loc[command, "flow_rate"] + 30.0
    result.loc[command, "label"] = 1
    result.loc[command, "scenario"] = "command_injection"

    replay_values = result.loc[replay_source, "temperature"].to_numpy()
    if len(replay_values) != len(result.loc[replay, "temperature"]):
        raise ValueError("Replay source and target windows must have equal lengths")
    result.loc[replay, "temperature"] = replay_values
    result.loc[replay, "label"] = 1
    result.loc[replay, "scenario"] = "temperature_replay"
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--test-start", type=int, default=700)
    parser.add_argument("--output", default="data/ics_sensor_data.csv")
    args = parser.parse_args()

    if args.test_start >= args.samples:
        parser.error("--test-start must be smaller than --samples")
    normal = generate_normal_process(args.samples, args.seed)
    dataset = inject_anomalies(normal, args.test_start)
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    dataset.to_csv(args.output, index=False)
    print(f"Saved {args.output}: {len(dataset)} records, "
          f"{int(dataset['label'].sum())} attacks")


if __name__ == "__main__":
    main()
