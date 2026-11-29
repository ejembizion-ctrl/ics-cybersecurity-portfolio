# Research and Methodology

## Scope

This repository is an educational ICS/OT cybersecurity portfolio. It demonstrates synthetic telemetry analysis, simulated Modbus traffic inspection, and experimental vulnerability prioritisation. It does not claim operational detection performance or provide a production control-system deployment.

## Architecture

1. Project 1 generates reproducible sensor telemetry and a labelled synthetic holdout.
2. Project 1 scales training data, trains a normal-only Isolation Forest, then applies a chronological holdout.
3. Project 2 builds and parses Modbus TCP application data units and applies deterministic rule alerts.
4. Project 3 retrieves NVD 2.0 records, extracts CVSS metrics, validates fields, computes an experimental score, and renders HTML/JSON.

## Project 1 assumptions

- Normal process behaviour is represented by sinusoidal and stochastic sensor signals.
- The default 70/30 chronological split avoids future-data leakage.
- Labels describe deliberately injected synthetic scenarios, not measured compromise observations.
- Isolation Forest contamination is a model sensitivity parameter. The repository compares 1%, 2%, 5%, and 10% assumptions with a normal-only three-standard-deviation baseline.
- StandardScaler is fitted only on normal observations from the training segment.

## Experimental protocol

Run Project 1 with the default seed and holdout. The detector writes `experiment_results.json` in the results directory. Report false-positive rate and attack recall together; a contamination value with low recall or a high false-positive rate is not acceptable merely because accuracy is high.

## Project 2 assumptions

- The packet stream is synthetic and each entry is a valid request ADU or an intentionally representative attack ADU.
- IP whitelisting is illustrative and should not be treated as complete asset inventory.
- A register scan is 16 or more distinct addresses in 60 seconds by a non-whitelisted source; this threshold is configurable.
- The implementation demonstrates protocol structure and rules, not encrypted transport, response PDUs, live capture, or vendor-specific Modbus extensions.

## Project 3 assumptions

- CVSS supplies a base technical severity, not an OT consequence or patch-priority value.
- The bonus model uses network reachability, no-prerequisite privilege, high availability impact, and critical base severity.
- Offline records are demonstration snapshots and must be traced to NVD detail URLs. Live NVD records remain the source of truth.
- HTML output is escaped, but a local report should still be reviewed because CVE data is untrusted text.

## Risk formula

```text
base = CVSS base score * 6
score = min(base
    + 15 if attack vector is network
    + 10 if privileges required is none
    + 10 if availability impact is high
    + 5 if base severity is critical,
    100)
```

This formula is experimental and not a CISA KEV, EPSS, NIST, or vendor risk score.

## Limitations

- Synthetic data may omit operational autocorrelation and equipment-specific process dynamics.
- The 70/30 split is a demonstration holdout, not cross-validated process-facility evaluation.
- Modbus writes and reads are simulated rather than captured from a plant.
- NVD keyword search can retrieve false positives; asset/vendor/context filtering is required before operational use.
- The offline CVE bundle can become stale and must not be used as current vulnerability intelligence.

## References

- NIST SP 800-82 Rev. 3, Guide to Operational Technology (OT) Security
- NIST NVD CVE API 2.0 documentation
- Modbus Application Protocol Specification V1.1b3
- Liu, Ting, Zhou (2008), Isolation Forest, ICDM
