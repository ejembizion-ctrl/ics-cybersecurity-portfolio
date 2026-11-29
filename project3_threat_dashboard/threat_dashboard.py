"""ICS/OT CVE dashboard with validation and experimental risk scoring."""

import argparse
from html import escape
import json
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


ICS_VENDORS = ["Siemens", "Schneider Electric", "Rockwell Automation", "Honeywell", "ABB"]
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RESULTS_DIR = "results"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


SAMPLE_CVES: List[Dict[str, Any]] = [
    {
        "id": "CVE-2023-38380", "vendor": "Siemens",
        "description": "A memory-release defect in several Siemens web-server implementations could allow a network attacker to cause a denial-of-service condition.",
        "cvss_score": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "severity": "HIGH", "published": "2023-12-12",
        "cwe": "CWE-400", "affected_product": "SIMATIC communication products",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2023-38380",
    },
    {
        "id": "CVE-2023-29150", "vendor": "mySCADA Technologies",
        "description": "mySCADA myPRO versions 8.26.0 and earlier have parameters that an authenticated user could exploit to inject arbitrary operating-system commands.",
        "cvss_score": 8.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "severity": "HIGH", "published": "2023-04-27",
        "cwe": "CWE-78", "affected_product": "myPRO",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2023-29150",
    },
    {
        "id": "CVE-2022-3752", "vendor": "Rockwell Automation",
        "description": "An NVD-listed Rockwell Automation vulnerability affecting CompactLogix 5480 and related products.",
        "cvss_score": 8.6, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H",
        "severity": "HIGH", "published": "2022-11-03",
        "cwe": "CWE-20", "affected_product": "CompactLogix 5480",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2022-3752",
    },
    {
        "id": "CVE-2023-1709", "vendor": "Siemens / Datalogics",
        "description": "Datalogics APDFL versions 18.0.4PlusP1e and earlier contain a stack-based buffer overflow that could cause a crash while rendering corrupted-font documents.",
        "cvss_score": 7.8, "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "severity": "HIGH", "published": "2023-06-07",
        "cwe": "CWE-787", "affected_product": "JT2Go / Teamcenter Visualization / APDFL",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2023-1709",
    },
    {
        "id": "CVE-2023-0228", "vendor": "ABB",
        "description": "Improper authentication in ABB Symphony Plus S+ Operations affects 2.x and 3.x releases.",
        "cvss_score": 8.8, "cvss_vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "HIGH", "published": "2023-03-02",
        "cwe": "CWE-287", "affected_product": "Symphony Plus S+ Operations",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2023-0228",
    },
    {
        "id": "CVE-2022-38465", "vendor": "Siemens",
        "description": "A vulnerability in Siemens S7-1200 and S7-1500 CPUs could allow attackers to decrypt and modify communication between the CPU and TIA Portal.",
        "cvss_score": 7.7, "cvss_vector": "AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "severity": "HIGH", "published": "2022-10-11",
        "cwe": "CWE-321", "affected_product": "SIMATIC S7-1200/1500",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2022-38465",
    },
    {
        "id": "CVE-2023-3595", "vendor": "Rockwell Automation",
        "description": "Rockwell Automation ControlLogix 1756 EtherNet/IP Communication Module allows remote code execution via specially crafted CIP messages. Exploited in the wild.",
        "cvss_score": 9.8, "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "CRITICAL", "published": "2023-07-12",
        "cwe": "CWE-787", "affected_product": "ControlLogix 1756",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2023-3595",
    },
    {
        "id": "CVE-2023-41373", "vendor": "F5",
        "description": "A directory-traversal vulnerability in the BIG-IP Configuration Utility may allow an authenticated attacker to execute commands on the appliance.",
        "cvss_score": 9.9, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        "severity": "CRITICAL", "published": "2023-10-10",
        "cwe": "CWE-22", "affected_product": "BIG-IP",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2023-41373",
    },
    {
        "id": "CVE-2022-34151", "vendor": "OMRON",
        "description": "Hard-coded credentials in OMRON NJ/NX/NX1 controllers, Sysmac Studio, and NA-series programmable terminals may allow access to affected controllers.",
        "cvss_score": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "CRITICAL", "published": "2022-07-04",
        "cwe": "CWE-798", "affected_product": "NJ/NX/NX1 and Sysmac Studio",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2022-34151",
    },
    {
        "id": "CVE-2023-27975", "vendor": "Schneider Electric",
        "description": "Insufficiently protected credentials in EcoStruxure Control Expert may allow local unauthorized access to a project file.",
        "cvss_score": 7.1, "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "severity": "HIGH", "published": "2024-02-14",
        "cwe": "CWE-522", "affected_product": "EcoStruxure Control Expert",
        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2023-27975",
    },
]


# ── Risk Scoring ─────────────────────────────────────────────────────────────
def compute_risk_score(cve: Dict[str, Any]) -> float:
    """
    ICS-specific risk score (0–100) that amplifies CVSS for:
      - Network-accessible (AV:N) vulnerabilities (+15) — critical in ICS flat networks
      - No authentication required (PR:N) (+10)
      - High impact on Availability (+10) — downtime = physical consequences in OT
      - CRITICAL CVSS severity (+5 bonus)

    This mirrors the CISA/ICS-CERT risk prioritisation approach.
    """
    base  = float(cve.get("cvss_score", 5.0)) * 6.0    # scale 0-10 → 0-60
    bonus = 0.0
    vec   = cve.get("cvss_vector", "")

    if "AV:N" in vec:  bonus += 15   # network-reachable PLC/HMI
    if "PR:N" in vec:  bonus += 10   # no credentials needed
    if "A:H"  in vec:  bonus += 10   # availability impact → physical downtime risk
    if cve.get("severity") == "CRITICAL": bonus += 5

    return min(base + bonus, 100.0)


def validate_cve(cve: Dict[str, Any]) -> bool:
    """Reject malformed records before scoring or rendering."""
    cve_id = str(cve.get("id", "")).strip()
    if not CVE_RE.match(cve_id):
        return False
    try:
        score = float(cve.get("cvss_score", -1))
    except (TypeError, ValueError):
        return False
    if not 0.0 <= score <= 10.0:
        return False
    if cve.get("severity") not in {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}:
        return False
    return isinstance(cve.get("description"), str) and bool(cve["description"].strip())


def extract_cvss(metrics: Dict[str, Any]):
    """Prefer NVD CVSS v3.1, then v3.0, v2.0, preserving vectors and severity."""
    candidates = (
        ("cvssMetricV40", "cvssData"),
        ("cvssMetricV31", "cvssData"),
        ("cvssMetricV30", "cvssData"),
        ("cvssMetricV2", "cvssData"),
    )
    for metric_name, data_name in candidates:
        metric_list = metrics.get(metric_name, [])
        if not isinstance(metric_list, list):
            continue
        primary = next((item for item in metric_list
                        if item.get("type") == "Primary"), None)
        selected = primary or (metric_list[0] if metric_list else None)
        if not selected:
            continue
        cvss_data = selected.get(data_name, {})
        score = cvss_data.get("baseScore")
        if metric_name == "cvssMetricV2":
            score = cvss_data.get("baseScore")
            vector = cvss_data.get("vectorString", "")
            severity = selected.get("baseSeverity", cvss_data.get("baseSeverity", "UNKNOWN"))
        else:
            vector = cvss_data.get("vectorString", "")
            severity = cvss_data.get("baseSeverity", "UNKNOWN")
        if isinstance(score, (int, float)):
            return float(score), str(vector), str(severity).upper()
    return 0.0, "", "UNKNOWN"


# ── NVD API ───────────────────────────────────────────────────────────────────
def fetch_nvd_cves(keyword: str, max_results: int = 5) -> List[Dict[str, Any]]:
    """Query the NIST NVD API for CVEs matching keyword."""
    if not HAS_REQUESTS:
        return []
    try:
        params = {"keywordSearch": keyword, "resultsPerPage": max_results}
        r = requests.get(NVD_API_URL, params=params, timeout=10)
        r.raise_for_status()
        items = r.json().get("vulnerabilities", [])
        results = []
        for item in items:
            cve_data = item.get("cve", {})
            cve_id   = cve_data.get("id", "N/A")
            desc     = next(
                (d["value"] for d in cve_data.get("descriptions", []) if d["lang"] == "en"),
                "No description."
            )
            metrics = cve_data.get("metrics", {})
            score, vector, severity = extract_cvss(metrics)
            published = cve_data.get("published", "")[:10]
            cwe = ""
            weaknesses = cve_data.get("weaknesses", [])
            if weaknesses:
                descriptions = weaknesses[0].get("description", [])
                cwe = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
            record = {
                "id": cve_id, "vendor": keyword, "description": desc,
                "cvss_score": score, "cvss_vector": vector,
                "severity": severity.upper(), "published": published,
                "cwe": cwe, "affected_product": "",
            }
            if validate_cve(record):
                results.append(record)
        return results
    except requests.Timeout:
        print(f"[!] NVD timed out for {keyword}")
        return []
    except requests.HTTPError as exc:
        print(f"[!] NVD HTTP error for {keyword}: {exc}")
        return []
    except requests.RequestException as exc:
        print(f"[!] NVD request failed for {keyword}: {exc}")
        return []
    except (ValueError, KeyError, TypeError) as exc:
        print(f"[!] Invalid NVD response for {keyword}: {exc}")
        return []


# ── HTML Report ───────────────────────────────────────────────────────────────
SEVERITY_COLOUR = {
    "CRITICAL": "#dc2626",
    "HIGH":     "#ea580c",
    "MEDIUM":   "#ca8a04",
    "LOW":      "#16a34a",
    "UNKNOWN":  "#6b7280",
}

def score_bar(score: float) -> str:
    width = int(score)
    colour = ("#dc2626" if score >= 80 else
              "#ea580c" if score >= 60 else
              "#ca8a04" if score >= 40 else "#16a34a")
    return (f'<div style="background:#e5e7eb;border-radius:4px;height:10px;width:100%;margin-top:4px">'
            f'<div style="background:{colour};width:{width}%;height:10px;border-radius:4px"></div></div>'
            f'<small style="color:{colour};font-weight:700">{score:.1f}/100</small>')


def render_html(cves: List[Dict[str, Any]], out_dir: str) -> str:
    cves_sorted = sorted(cves, key=lambda c: c["risk_score"], reverse=True)
    rows = ""
    for c in cves_sorted:
        sev_col = SEVERITY_COLOUR.get(c["severity"], "#6b7280")
        cve_id = escape(str(c["id"]))
        vendor = escape(str(c["vendor"]))
        product = escape(str(c.get("affected_product", "")))
        description = escape(str(c["description"])[:180])
        severity = escape(str(c["severity"]))
        cwe = escape(str(c.get("cwe", "")))
        published = escape(str(c["published"]))
        rows += f"""
        <tr>
          <td><code style="font-size:0.78rem">{cve_id}</code></td>
          <td><strong>{vendor}</strong><br><small>{product}</small></td>
          <td style="font-size:0.82rem;max-width:260px">{description}...</td>
          <td style="text-align:center">
            <span style="background:{sev_col};color:white;border-radius:4px;padding:2px 8px;font-size:0.75rem;font-weight:700">
              {severity}
            </span><br>
            <small>CVSS {c['cvss_score']}</small>
          </td>
          <td>{score_bar(c['risk_score'])}</td>
          <td style="font-size:0.78rem">{cwe}</td>
          <td style="font-size:0.78rem">{published}</td>
        </tr>"""

    vendor_counts = {}
    for c in cves_sorted:
        vendor_counts[c["vendor"]] = vendor_counts.get(c["vendor"], 0) + 1

    critical_count = sum(1 for c in cves_sorted if c["severity"] == "CRITICAL")
    high_count     = sum(1 for c in cves_sorted if c["severity"] == "HIGH")
    avg_risk       = sum(c["risk_score"] for c in cves_sorted) / len(cves_sorted) if cves_sorted else 0

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ICS Threat Intelligence Dashboard</title>
<style>
  body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;margin:0;background:#f1f5f9;color:#1e293b}}
  .header{{background:linear-gradient(135deg,#1e3a8a,#7c3aed);color:white;padding:32px;}}
  .header h1{{margin:0 0 6px;font-size:1.6rem}} .header p{{margin:0;opacity:.85;font-size:.9rem}}
  .stats{{display:flex;gap:16px;padding:20px 32px;flex-wrap:wrap}}
  .stat{{background:white;border-radius:10px;padding:16px 22px;flex:1;min-width:140px;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
  .stat .val{{font-size:2rem;font-weight:800;}} .stat .lbl{{font-size:.8rem;color:#64748b}}
  .content{{padding:0 32px 40px}}
  table{{width:100%;border-collapse:collapse;background:white;border-radius:10px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
  th{{background:#1e3a8a;color:white;padding:10px 12px;text-align:left;font-size:.78rem;text-transform:uppercase}}
  td{{padding:10px 12px;border-bottom:1px solid #f1f5f9;vertical-align:top}}
  tr:last-child td{{border-bottom:none}} tr:hover td{{background:#f8fafc}}
  .generated{{font-size:.78rem;color:#94a3b8;padding:0 32px 20px}}
</style>
</head>
<body>
<div class="header">
  <h1>🏭 ICS / OT Threat Intelligence Dashboard</h1>
  <p>CVE risk scoring for critical infrastructure vendors — Siemens · Schneider Electric · Rockwell · Honeywell · ABB</p>
</div>
<div class="stats">
  <div class="stat"><div class="val" style="color:#2563eb">{len(cves_sorted)}</div><div class="lbl">Total CVEs</div></div>
  <div class="stat"><div class="val" style="color:#dc2626">{critical_count}</div><div class="lbl">Critical Severity</div></div>
  <div class="stat"><div class="val" style="color:#ea580c">{high_count}</div><div class="lbl">High Severity</div></div>
  <div class="stat"><div class="val" style="color:#7c3aed">{avg_risk:.0f}</div><div class="lbl">Avg Risk Score</div></div>
</div>
<div class="content">
  <table>
    <thead><tr>
      <th>CVE ID</th><th>Vendor / Product</th><th>Description</th>
      <th>Severity</th><th>ICS Risk Score</th><th>CWE</th><th>Published</th>
    </tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>
<div class="generated">Generated by ICS Threat Intelligence Dashboard · {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</div>
</body>
</html>"""

    out_path = os.path.join(out_dir, "threat_report.html")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    return out_path


# ── Main ──────────────────────────────────────────────────────────────────────
def main() -> None:
    parser = argparse.ArgumentParser(description="ICS CVE Threat Intelligence Dashboard")
    parser.add_argument("--offline", action="store_true",
                        help="Use bundled sample data (no internet required)")
    args = parser.parse_args()

    os.makedirs(RESULTS_DIR, exist_ok=True)

    if args.offline or not HAS_REQUESTS:
        print("[->] Using offline sample CVE data")
        cves = SAMPLE_CVES.copy()
    else:
        print("[->] Querying NIST NVD API for ICS CVEs")
        cves = []
        for vendor in ICS_VENDORS:
            print(f"    Fetching: {vendor}")
            fetched = fetch_nvd_cves(vendor, max_results=4)
            if fetched:
                cves.extend(fetched)
            else:
                # fall back to sample data for this vendor
                fallback = [c for c in SAMPLE_CVES if c["vendor"] == vendor]
                cves.extend(fallback)
                print(f"    (API unavailable — using {len(fallback)} sample CVEs for {vendor})")
            time.sleep(0.6)   # NVD rate limit: 5 requests/30s without API key

        if not cves:
            print("    [!] No live data — falling back to sample dataset")
            cves = SAMPLE_CVES.copy()

    # Score
    cves = [dict(cve) for cve in cves if validate_cve(cve)]
    if not cves:
        print("[!] No valid CVE records were available")
        cves = [dict(cve) for cve in SAMPLE_CVES if validate_cve(cve)]
    for cve in cves:
        cve["risk_score"] = compute_risk_score(cve)

    # Save JSON
    json_path = os.path.join(RESULTS_DIR, "cve_scores.json")
    with open(json_path, "w") as f:
        json.dump(sorted(cves, key=lambda c: c["risk_score"], reverse=True), f, indent=2)

    # Generate HTML report
    html_path = render_html(cves, RESULTS_DIR)

    # Console summary
    cves_sorted = sorted(cves, key=lambda c: c["risk_score"], reverse=True)
    print("\nTop 5 Highest-Risk ICS CVEs")
    for i, c in enumerate(cves_sorted[:5], 1):
        print(f"  [{i}] {c['id']:20s}  Risk={c['risk_score']:5.1f}  CVSS={c['cvss_score']}  {c['vendor']}")
        print(f"      {c['description'][:90]}...")

    print(f"\n[+] HTML report saved -> {html_path}")
    print(f"[+] JSON scores saved -> {json_path}")
    print(f"\n    Open {html_path} in your browser to view the dashboard.")


if __name__ == "__main__":
    main()
