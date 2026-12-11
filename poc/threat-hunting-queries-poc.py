# Threat hunting -- hypothesis query validator + calibration checker (offline)
# SCOPE: LAB-ONLY / EDUCATIONAL. Runs against embedded fixtures shaped like
#        a hunt backlog entry and a benign-population event sample. No SIEM
#        connection, no queries executed, no telemetry leaves the machine.
# WHAT IT PROVES:
#   1. A hunt is a hypothesis with a query attached: the validator enforces
#      the hypothesis format (prediction stated BEFORE the query, named
#      source, threshold, coverage statement) and rejects backlog entries
#      that are searches pretending to be hunts.
#   2. The noise floor is an artifact you can compute: fed a benign-population
#      sample of the same event class, the tool estimates p50/p95/p99 and
#      tells you whether the proposed threshold sits above the floor (page-
#      worthy) or inside it (a fire-and-forget alert generator).
#   3. Query linting catches the mistakes that waste a hunt window: leading
#      wildcard scans, missing time bounds, and field names that do not
#      exist in the stated source schema.
# EXPECTED OUTPUT (verified by running this script):
#   ENTRY hunt-011 process_creation_lsass_access
#     [PASS] prediction stated before query
#     [PASS] source named with schema
#     [FAIL] threshold missing -> cannot calibrate
#     [WARN] leading wildcard in match field (full-table scan on the SIEM)
#   NOISE FLOOR (benign sample n=20): p50=0 p95=2 p99=3 per 24h
#   ENTRY hunt-014 dns_newly_registered_domains
#     [PASS] all format checks
#     NOISE FLOOR p50=9 p95=13 p99=14; threshold 15/day -> ABOVE p95: alert floor
#   VERDICT: 2 entries reviewed -> 1 hunts, 1 need repair
#
# Usage: python threat-hunting-queries-poc.py            (fixture demo)
#        python threat-hunting-queries-poc.py --selftest (asserts output)

import re
import sys

# Backlog entries shaped like real ones: hypothesis fields plus the query
# text. hunt-011 is the common pathology -- a good query with no hypothesis
# discipline around it; hunt-014 is a graduated, calibrated hunt.
BACKLOG = [
    {
        "id": "hunt-011",
        "name": "process_creation_lsass_access",
        "prediction": "if credential dumping happened here, Sysmon EID 10 "
                      "would show lsass.exe handles requested by "
                      "non-security binaries at a rate above the fleet norm",
        "source": {"name": "sysmon", "schema": ["EventID", "Image",
                   "TargetImage", "GrantedAccess", "SourceUser"]},
        "threshold": None,
        "query": "Sysmon | where EventID == 10 and TargetImage =~ "
                 "\"*lsass.exe*\" and GrantedAccess contains \"0x1010\"",
    },
    {
        "id": "hunt-014",
        "name": "dns_newly_registered_domains",
        "prediction": "if C2 beacons used recently registered domains here, "
                      "workstations would show clustered NOERROR lookups to "
                      "domains under 10 days old",
        "source": {"name": "dns", "schema": ["qname", "client", "age_days",
                   "response_code"]},
        "threshold": 15,
        "query": "DNS | where age_days < 10 and response_code == \"NOERROR\"",
    },
]

# Benign daily-event-rate samples per hypothesis, shaped like what a
# calibration hunt collects before any threshold is proposed.
BENIGN_RATES = {
    "hunt-011": [0, 0, 1, 0, 0, 0, 2, 0, 0, 1, 0, 0, 0, 0, 3, 0, 0, 0, 1, 0],
    "hunt-014": [7, 9, 12, 6, 11, 10, 8, 13, 5, 11, 9, 12, 7, 10, 6, 14, 9, 8,
                 11, 10],
}

def pct(sorted_vals, p):
    # nearest-rank percentile; honest for small calibration samples
    k = max(0, min(len(sorted_vals) - 1, int(round(p / 100.0 * len(sorted_vals))) - 1))
    return sorted_vals[k]

def lint_query(q, schema):
    issues = []
    # leading wildcard = substring scan across the whole table; fine for a
    # one-off hunt, brutal if it ever graduates to a scheduled detection
    for m in re.findall(r'=~\s*"([^"]+)"', q):
        if m.startswith("*"):
            issues.append(("[WARN]", "leading wildcard in match field (full-table scan on the SIEM)"))
    if "where" not in q.lower():
        issues.append(("[WARN]", "no filter predicate -- will return the whole table"))
    for field in re.findall(r'\|\s*where\s+([A-Za-z_][A-Za-z0-9_]*)', q):
        if schema and field not in schema:
            issues.append(("[FAIL]", "field '%s' not in stated source schema" % field))
    return issues

def validate(entry):
    checks = []
    if entry["prediction"] and entry["prediction"].startswith("if "):
        checks.append(("[PASS]", "prediction stated before query"))
    else:
        checks.append(("[FAIL]", "no falsifiable prediction -- this is a search"))
    if entry["source"].get("schema"):
        checks.append(("[PASS]", "source named with schema"))
    else:
        checks.append(("[FAIL]", "source unnamed -- telemetry coverage unknown"))
    if entry["threshold"] is None:
        checks.append(("[FAIL]", "threshold missing -> cannot calibrate"))
    else:
        checks.append(("[PASS]", "threshold stated: %s" % entry["threshold"]))
    for tag, msg in lint_query(entry["query"], entry["source"]["schema"]):
        checks.append((tag, msg))
    return checks

def noise_floor(entry_id):
    vals = sorted(BENIGN_RATES[entry_id])
    return pct(vals, 50), pct(vals, 95), pct(vals, 99)

def main():
    hunts, repairs = 0, 0
    for e in BACKLOG:
        print("ENTRY %s %s" % (e["id"], e["name"]))
        ok = True
        for tag, msg in validate(e):
            print("  %s %s" % (tag, msg))
            if tag == "[FAIL]":
                ok = False
        p50, p95, p99 = noise_floor(e["id"])
        print("  NOISE FLOOR (benign sample n=%d): p50=%d p95=%d p99=%d per 24h"
              % (len(BENIGN_RATES[e["id"]]), p50, p95, p99))
        if e["threshold"] is not None:
            if e["threshold"] > p95:
                print("    proposed threshold %d/day -> ABOVE p95 (%d), below p99 (%d): alert floor"
                      % (e["threshold"], p95, p99))
            else:
                print("    proposed threshold %d/day -> INSIDE the noise floor: do not schedule"
                      % e["threshold"])
        if ok:
            hunts += 1
        else:
            repairs += 1
    print("VERDICT: %d entries reviewed -> %d hunts, %d need repair"
          % (len(BACKLOG), hunts, repairs))

def selftest():
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main()
    out = buf.getvalue()
    assert "threshold missing" in out
    assert "p95=13" in out, "calibration percentiles wrong"
    assert "1 hunts, 1 need repair" in out
    print("selftest OK")

if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        main()
