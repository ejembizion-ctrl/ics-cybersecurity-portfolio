# ICS Threat Intelligence Dashboard

Fetches CVE records for selected ICS vendors and creates an HTML and JSON report.

```bash
pip install -r requirements.txt
python threat_dashboard.py --offline
python threat_dashboard.py
```

Live requests use NVD's public API. NVD rate limits and temporary outages fall back to bundled sample records with a console notice.

## Experimental risk model

The report score is **not** an NIST, CISA, or vendor priority score. It is:

`min(CVSS base score * 6 + bonuses, 100)`

- Network attack vector (`AV:N`): +15
- No privileges required (`PR:N`): +10
- High availability impact (`A:H`): +10
- CVSS severity CRITICAL: +5

Records are rejected unless they have a CVE-shaped ID, a numeric CVSS score between 0 and 10, a recognised severity, and a non-empty description. Rendered text is HTML-escaped.
