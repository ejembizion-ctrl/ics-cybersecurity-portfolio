"""
detector.py
-----------
Trains an Isolation Forest model to detect anomalies in ICS sensor data,
then evaluates it and saves a visualisation of results.

Why Isolation Forest?
  - Works well on unlabelled / mostly-normal data (realistic for ICS)
  - Does not assume a distribution — good for heterogeneous sensor streams
  - Used in real-world ICS security tools (e.g. Claroty, Dragos)

Usage:
    python generate_data.py   # creates data/ics_sensor_data.csv
    python detector.py        # trains model, prints report, saves plot
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix
import os

# ── Configuration ────────────────────────────────────────────────────────────
DATA_PATH       = "data/ics_sensor_data.csv"
RESULTS_DIR     = "results"
FEATURES        = ["temperature", "pressure", "flow_rate", "pH", "valve_position"]
CONTAMINATION   = 0.13   # approximate fraction of anomalies expected
RANDOM_STATE    = 42
# ─────────────────────────────────────────────────────────────────────────────


def load_data(path: str) -> pd.DataFrame:
    df = pd.read_csv(path, parse_dates=["timestamp"])
    print(f"[✓] Loaded {len(df)} rows from {path}")
    return df


def train_model(X: np.ndarray) -> tuple:
    """Scale features and fit Isolation Forest. Returns (model, scaler)."""
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=200,
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    model.fit(X_scaled)
    return model, scaler


def predict(model, scaler, X: np.ndarray) -> np.ndarray:
    """Return binary labels: 1 = anomaly, 0 = normal."""
    X_scaled = scaler.transform(X)
    raw = model.predict(X_scaled)          # sklearn returns -1 / +1
    return np.where(raw == -1, 1, 0)       # convert to 1 / 0


def plot_results(df: pd.DataFrame, y_pred: np.ndarray, out_dir: str) -> None:
    """Save a 5-panel time-series plot highlighting detected anomalies."""
    os.makedirs(out_dir, exist_ok=True)
    anomaly_mask = y_pred == 1
    ts = df["timestamp"]

    fig, axes = plt.subplots(len(FEATURES), 1, figsize=(14, 10), sharex=True)
    fig.suptitle(
        "ICS Sensor Anomaly Detection — Isolation Forest",
        fontsize=14, fontweight="bold", y=1.01,
    )

    colours = ["#2196F3", "#4CAF50", "#FF9800", "#9C27B0", "#F44336"]
    for ax, feat, colour in zip(axes, FEATURES, colours):
        ax.plot(ts, df[feat], colour, linewidth=0.9, label=feat)
        ax.fill_between(
            ts, df[feat].min(), df[feat].max(),
            where=anomaly_mask,
            alpha=0.25, color="red", label="Detected anomaly",
        )
        # Mark true anomalies with triangles
        true_mask = df["label"] == 1
        ax.scatter(
            ts[true_mask], df.loc[true_mask, feat],
            marker="^", color="darkred", s=10, zorder=5,
            label="True anomaly" if feat == FEATURES[0] else "",
        )
        ax.set_ylabel(feat, fontsize=9)
        ax.grid(True, alpha=0.3)

    axes[-1].xaxis.set_major_formatter(mdates.DateFormatter("%H:%M\n%b %d"))
    axes[-1].xaxis.set_major_locator(mdates.HourLocator(interval=2))
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper right", fontsize=9, framealpha=0.9)

    plt.tight_layout()
    out_path = os.path.join(out_dir, "anomaly_detection_plot.png")
    plt.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"[✓] Plot saved → {out_path}")


def main() -> None:
    # 1. Load
    df = load_data(DATA_PATH)
    X  = df[FEATURES].values
    y_true = df["label"].values

    # 2. Train
    print("\n[→] Training Isolation Forest …")
    model, scaler = train_model(X)

    # 3. Predict
    y_pred = predict(model, scaler, X)

    # 4. Evaluate
    print("\n── Classification Report ──────────────────────────────────")
    print(classification_report(y_true, y_pred, target_names=["Normal", "Anomaly"]))

    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    print(f"Confusion matrix  →  TP={tp}  FP={fp}  FN={fn}  TN={tn}")
    print(f"False-positive rate: {fp / (fp + tn) * 100:.1f}%")
    print(f"Detection rate:      {tp / (tp + fn) * 100:.1f}%")

    # 5. Visualise
    print()
    plot_results(df, y_pred, RESULTS_DIR)
    print("\n[✓] Done. Check the results/ folder.")


if __name__ == "__main__":
    main()
