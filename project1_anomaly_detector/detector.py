"""Chronological, normal-only training and held-out evaluation."""

import argparse
import os

import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.preprocessing import StandardScaler

DATA_PATH = "data/ics_sensor_data.csv"
RESULTS_DIR = "results"
FEATURES = ["temperature", "pressure", "flow_rate", "pH", "valve_position"]
RANDOM_STATE = 42


def load_data(path: str) -> pd.DataFrame:
    df = pd.read_csv(path, parse_dates=["timestamp"])
    required = set(FEATURES) | {"timestamp", "label"}
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"Missing required columns: {sorted(missing)}")
    return df


def chronological_split(df: pd.DataFrame, train_fraction: float = 0.70):
    df = df.sort_values("timestamp").reset_index(drop=True)
    split = int(len(df) * train_fraction)
    train = df.iloc[:split]
    test = df.iloc[split:]
    normal_train = train[train["label"] == 0]
    if normal_train.empty:
        raise ValueError("Training split contains no normal observations")
    return normal_train, test


def train_model(normal_train: pd.DataFrame, contamination: float = 0.02):
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(normal_train[FEATURES].values)
    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    model.fit(X_scaled)
    return model, scaler


def predict(model, scaler, df: pd.DataFrame) -> np.ndarray:
    X_scaled = scaler.transform(df[FEATURES].values)
    return np.where(model.predict(X_scaled) == -1, 1, 0)


def evaluate(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    report = classification_report(
        y_true, y_pred, labels=[0, 1], target_names=["Normal", "Anomaly"],
        output_dict=True, zero_division=0,
    )
    return {
        "classification_report": report,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "detection_rate": tp / (tp + fn) if tp + fn else 0.0,
    }


def plot_results(df: pd.DataFrame, y_pred: np.ndarray, out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    anomaly_mask = y_pred == 1
    fig, axes = plt.subplots(len(FEATURES), 1, figsize=(14, 10), sharex=True)
    for ax, feature in zip(axes, FEATURES):
        ax.plot(df["timestamp"], df[feature], linewidth=0.9)
        ax.fill_between(
            df["timestamp"], df[feature].min(), df[feature].max(),
            where=anomaly_mask, alpha=0.25, color="red",
        )
        ax.set_ylabel(feature)
        ax.grid(True, alpha=0.3)
    axes[-1].xaxis.set_major_formatter(mdates.DateFormatter("%H:%M\n%b %d"))
    out_path = os.path.join(out_dir, "anomaly_detection_plot.png")
    fig.tight_layout()
    fig.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default=DATA_PATH)
    parser.add_argument("--results", default=RESULTS_DIR)
    args = parser.parse_args()
    df = load_data(args.data)
    normal_train, test = chronological_split(df)
    model, scaler = train_model(normal_train)
    y_pred = predict(model, scaler, test)
    metrics = evaluate(test["label"].to_numpy(), y_pred)

    print("Chronological holdout: first 70% trains, final 30% tests")
    print("Training rows (normal only):", len(normal_train))
    print("Test rows:", len(test))
    print(classification_report(
        test["label"].to_numpy(), y_pred, labels=[0, 1],
        target_names=["Normal", "Anomaly"], zero_division=0,
    ))
    cm = metrics["confusion_matrix"]
    print(f"Confusion matrix: TP={cm['tp']} FP={cm['fp']} FN={cm['fn']} TN={cm['tn']}")
    print(f"False-positive rate: {metrics['false_positive_rate']:.1%}")
    print(f"Detection rate: {metrics['detection_rate']:.1%}")
    print("Plot:", plot_results(test, y_pred, args.results))


if __name__ == "__main__":
    main()
