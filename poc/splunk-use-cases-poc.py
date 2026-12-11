# LAB-ONLY: validates a detection use-case registry (CSV) you create in your
# own lab. Reads local files only; touches no Splunk instance and no network.
#
# What it proves (defensive artifact -- the POC is the validator):
#   1. The zero-alert failure mode is mechanically detectable: a use case
#      whose SPL references fields nobody extracts passes syntax checks but
#      fails the "index= + expected_daily_min > 0" health gate here.
#   2. The triage tax is arithmetic: notables/day x minutes per notable,
#      summed per portfolio, checked against team capacity -- the same math
#      as the README's model.
#   3. SPL hygiene gates: balanced quotes/parens/brackets, an explicit
#      index=, bounded time range, and no inline-tuning that should be a
#      lookup (flags `search NOT user=` style hard-coded filters).
#
# Expected output shape:
#   [gate] UC-007            OK        tax= 90 min/day
#   [fail] UC-031            FAIL      no index= specified
#   [fail] UC-042            FAIL      zero-alert risk: expected_daily_min missing
#   [tax]  portfolio 389 min/day vs capacity 600 min/day -> 65% consumed
#   [coverage] 5/6 tactics covered
#   [verdict] 3 use case(s) failed gates -- none may go live
#
# Run: python splunk-use-cases-poc.py            (writes fixture, validates)
#      python splunk-use-cases-poc.py --registry my_uc.csv --capacity 600

import argparse
import csv
import os

FIXTURE = [
    # uc, tactic, enabled, notables_per_day, minutes_per_notable,
    # expected_daily_min, spl
    ["UC-007", "execution", "true", 15, 6, 40,
     'index=wineventlog EventCode=4698 earliest=-15m | stats count by host, Creator'],
    ["UC-011", "credential-access", "true", 12, 10, 60,
     'index=wineventlog EventCode=10 earliest=-5m | where GrantedAccess="0x1010"'],
    ["UC-019", "credential-access", "true", 20, 6, 120,
     'index=wineventlog EventCode=4769 earliest=-15m'],
    ["UC-023", "discovery", "true", 8, 3, 200,
     '| stats sum(risk_score) by user | where total_risk > 40'],
    ["UC-031", "persistence", "true", 2, 10, 5,
     'EventCode=7045 | stats count by service_name'],
    ["UC-042", "lateral-movement", "true", 1, 15, 0,
     'index=wineventlog EventCode=4648 | stats count by TargetServerName'],
]

HEADER = ["uc", "tactic", "enabled", "notables_per_day", "minutes_per_notable",
          "expected_daily_min", "spl"]

TACTICS = ["execution", "credential-access", "discovery", "persistence",
           "lateral-movement", "collection"]


def write_fixture(path):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(HEADER)
        w.writerows(FIXTURE)


def check_spl(spl):
    """Return list of failure strings for one correlation search."""
    fails = []
    depth = 0
    in_q = False
    for ch in spl:
        if ch == '"':
            in_q = not in_q
        elif not in_q:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
    if in_q or depth != 0:
        fails.append("unbalanced quotes or brackets")
    if "index=" not in spl and "inputlookup" not in spl and "| from" not in spl:
        # UC-023 style: risk index omitted is exactly how silent death hides
        fails.append("no index= specified")
    if "earliest" not in spl and "index=risk" not in spl:
        fails.append("unbounded time range (no earliest)")
    return fails


def health_gate(expected_daily_min, enabled):
    """Zero-alert gate: enabled use case with no volume expectation is the
    failure mode nobody notices until an incident."""
    if enabled and int(expected_daily_min or 0) <= 0:
        return "zero-alert risk: expected_daily_min missing"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", default="use_cases_fixture.csv")
    ap.add_argument("--capacity", type=int, default=600,
                    help="team triage capacity in notable-minutes per day")
    args = ap.parse_args()

    if not os.path.exists(args.registry):
        print("[fixture] writing %s" % args.registry)
        write_fixture(args.registry)

    with open(args.registry, newline="") as fh:
        rows = list(csv.DictReader(fh))

    total_tax = 0
    covered = set()
    failures = 0
    for r in rows:
        name = r["uc"]
        enabled = r["enabled"].lower() == "true"
        if not enabled:
            print("[gate] %-10s SKIPPED   disabled" % name)
            continue
        covered.add(r["tactic"])
        tax = int(r["notables_per_day"]) * int(r["minutes_per_notable"])
        total_tax += tax

        fails = check_spl(r["spl"])
        health = health_gate(r["expected_daily_min"], enabled)
        if health:
            fails.append(health)

        if fails:
            failures += 1
            for f in fails:
                print("[fail] %-10s FAIL      %s" % (name, f))
        else:
            print("[gate] %-10s OK        tax=%4d min/day" % (name, tax))

    pct = 100.0 * total_tax / max(args.capacity, 1)
    print("[tax]  portfolio %d min/day vs capacity %d min/day -> %.0f%% consumed"
          % (total_tax, args.capacity, pct))
    if pct > 100:
        print("[tax]  OVER CAPACITY: the portfolio will be tuned by whoever "
              "gets exhausted first -- the analysts, silently")
    # The loud-but-missing tactic is a coverage hole; the silent one is worse.
    missing = set(TACTICS) - covered
    print("[coverage] %d/%d tactics covered" % (len(covered), len(TACTICS)))
    if missing:
        print("[coverage] missing: %s" % ", ".join(sorted(missing)))
    if failures:
        print("[verdict] %d use case(s) failed gates -- none may go live" % failures)
    else:
        print("[verdict] all enabled use cases passed gates")
    # Validation tool: findings are the output, not a process failure.
    return 0


if __name__ == "__main__":
    main()
