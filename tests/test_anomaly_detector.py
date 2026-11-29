import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "project1_anomaly_detector"
sys.path.insert(0, str(PROJECT))

import generate_data
import detector


def test_generated_data_is_reproducible_and_scenarios_are_in_test_segment():
    first = generate_data.generate_normal_process(1000, 42)
    first = generate_data.inject_anomalies(first, 700)
    second = generate_data.generate_normal_process(1000, 42)
    second = generate_data.inject_anomalies(second, 700)

    pd.testing.assert_frame_equal(first, second)
    assert set(first.loc[700:, "scenario"].unique()) >= {
        "normal", "pressure_flatline", "command_injection", "temperature_replay"
    }
    assert first.loc[:699, "label"].eq(0).all()


def test_chronological_split_and_normal_only_training():
    df = generate_data.generate_normal_process(100, 42)
    normal_train, test = detector.chronological_split(df)

    assert len(normal_train) == 70
    assert len(test) == 30
    assert normal_train["label"].eq(0).all()
    assert test["timestamp"].min() > normal_train["timestamp"].max()


def test_contamination_experiment_runs_comparable_models():
    df = generate_data.generate_normal_process(100, 42)
    normal_train, test = detector.chronological_split(df)
    results = detector.contamination_experiment(normal_train, test)
    assert len(results) == 5
    assert {result["model"] for result in results} == {
        "isolation_forest", "normal_only_zscore"
    }
