"""
generate_data.py
----------------
Generates synthetic ICS sensor data for a chemical process plant.
Simulates normal operation and injects three types of anomalies
that mirror real cyberattack techniques documented in ICS-CERT advisories.

Sensor layout (simplified chemical reactor):
  - temperature    (°C)  : reactor vessel temperature
  - pressure       (bar) : reactor operating pressure
  - flow_rate      (L/min): feed flow rate
  - pH                   : process pH
  - valve_position (%)   : control valve opening
"""

import numpy as np
import pandas as pd
import os

np.random.seed(42)


def generate_normal_process(n_samples: int = 1000) -> pd.DataFrame:
    """Return a DataFrame of n_samples minutes of normal plant operation."""
    t = np.linspace(0, n_samples / 10, n_samples)

    temperature    = 85.0 + 1.5 * np.sin(0.05 * t) + np.random.normal(0, 0.4, n_samples)
    pressure       = 3.2  + 0.1 * np.sin(0.03 * t) + np.random.normal(0, 0.02, n_samples)
    flow_rate      = 50.0 + 2.0 * np.sin(0.04 * t) + np.random.normal(0, 0.5, n_samples)
    pH             = 7.1  + 0.05 * np.sin(0.02 * t) + np.random.normal(0, 0.02, n_samples)
    valve_position = 40.0 + 1.0 * np.sin(0.06 * t) + np.random.normal(0, 0.3, n_samples)

    return pd.DataFrame({
        "timestamp":      pd.date_range("2024-01-01", periods=n_samples, freq="1min"),
        "temperature":    temperature,
        "pressure":       pressure,
        "flow_rate":      flow_rate,
        "pH":             pH,
        "valve_position": valve_position,
        "label":          0,   # 0 = normal
    })


def inject_anomalies(df: pd.DataFrame) -> pd.DataFrame:
    """
    Inject three attack-pattern anomalies into a copy of df.

    1. Sensor spoofing  (rows 200-250) : pressure reported as perfectly flat.
       Mirrors Stuxnet-style false data injection to hide a real process change.

    2. Command injection (rows 400-430): valve suddenly opens to 95%.
       Mirrors unauthorised PLC command execution (Triton/TRISIS pattern).

    3. Replay attack    (rows 650-700) : temperature values recycled from an
       earlier window, masking what is really happening in the reactor.
    """
    df = df.copy()

    # --- Attack 1: Pressure flatline (sensor spoofing) ---
    df.loc[200:250, "pressure"] = 3.2
    df.loc[200:250, "label"]   = 1

    # --- Attack 2: Valve command injection ---
    df.loc[400:430, "valve_position"] = 95.0
    df.loc[400:430, "flow_rate"]     += 30.0
    df.loc[400:430, "label"]          = 1

    # --- Attack 3: Temperature replay attack ---
    replay = df.loc[100:150, "temperature"].values
    df.loc[650:700, "temperature"] = replay[: 51]
    df.loc[650:700, "label"]       = 1

    return df


if __name__ == "__main__":
    os.makedirs("data", exist_ok=True)
    normal    = generate_normal_process(1000)
    dataset   = inject_anomalies(normal)
    out_path  = "data/ics_sensor_data.csv"
    dataset.to_csv(out_path, index=False)

    n_total    = len(dataset)
    n_anomaly  = int(dataset["label"].sum())
    print(f"[✓] Saved {out_path}")
    print(f"    {n_total} records | {n_anomaly} anomalies ({n_anomaly / n_total * 100:.1f}%)")
