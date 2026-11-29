# Data Provenance

## Synthetic sensor data

Project 1 uses a deterministic NumPy pseudorandom generator. The seed, sample count, test boundary, and output path are command-line parameters. The default output has 1000 observations with one-minute timestamps beginning at 2024-01-01. Synthetic normal process values combine sinusoidal trends and Gaussian noise. Injected labels are scenario demonstrations:

- `pressure_flatline`
- `command_injection`
- `temperature_replay`

No real plant, employee, or customer data is used.

## Synthetic Modbus traffic

Project 2 uses Python's standard random generator with a default seed of 7. Addresses, IPs, function codes, values, and timestamps are generated in code. The traffic is protocol-shaped simulation data and is not a packet capture or evidence of real attacker activity.

## Offline CVE records

The `SAMPLE_CVES` fixture is a bundled demonstration snapshot for no-internet execution. Every corrected fixture entry should link to an NVD detail URL. CVE descriptions, CVSS values, published dates, products, and weaknesses can change as NVD records are enriched or revised.

Before relying on a fixture:

1. Open its `source_url`.
2. Compare the CVE ID, published date, description, affected product, CWE, and primary CVSS metric.
3. Record the verification date.
4. Prefer live NVD data for current reporting.

The live mode obtains records from `https://services.nvd.nist.gov/rest/json/cves/2.0`, extracts the primary or first available CVSS v3.1/v3.0/v2.0 metric, and rejects malformed records.
