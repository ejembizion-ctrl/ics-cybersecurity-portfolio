import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "project3_threat_dashboard"
sys.path.insert(0, str(PROJECT))

import threat_dashboard


def test_cve_validation_rejects_malformed_records():
    valid = {
        "id": "CVE-2024-12345",
        "description": "Valid description",
        "cvss_score": 8.1,
        "severity": "HIGH",
    }
    assert threat_dashboard.validate_cve(valid)

    invalid = dict(valid, id="not-a-cve", cvss_score=12)
    assert not threat_dashboard.validate_cve(invalid)


def test_risk_score_is_bounded_and_adds_ics_factors():
    cve = {
        "cvss_score": 9.8,
        "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "CRITICAL",
    }
    score = threat_dashboard.compute_risk_score(cve)
    assert 98.0 <= score <= 100.0


def test_html_report_escapes_user_and_api_text(tmp_path):
    cve = dict(threat_dashboard.SAMPLE_CVES[0])
    cve["vendor"] = "<script>alert(1)</script>"
    cve["description"] = "<img src=x onerror=alert(1)>"
    cve["risk_score"] = 75.0

    with tempfile.TemporaryDirectory() as directory:
        path = threat_dashboard.render_html([cve], directory)
        report = Path(path).read_text(encoding="utf-8")
    assert "&lt;script&gt;" in report
    assert "&lt;img" in report
    assert "<script>alert(1)</script>" not in report


def test_cvss_extraction_supports_v31_and_v30():
    v31 = {
        "cvssMetricV31": [{
            "type": "Primary",
            "cvssData": {
                "baseScore": 9.8,
                "baseSeverity": "CRITICAL",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            },
        }]
    }
    assert threat_dashboard.extract_cvss(v31)[0] == 9.8
    v30 = {
        "cvssMetricV30": [{
            "type": "Primary",
            "cvssData": {
                "baseScore": 7.5,
                "baseSeverity": "HIGH",
                "vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            },
        }]
    }
    assert threat_dashboard.extract_cvss(v30)[1].startswith("CVSS:3.0/")
