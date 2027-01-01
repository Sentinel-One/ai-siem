#!/usr/bin/env python3
"""Hunter state between runs. Standard library only, offline. One JSON file, owned by the hunter.

State holds: rolling Tier 0 baselines, hit fingerprints (first and last seen, run count), analyst
suppressions, the run interval with quiet-run backoff, and the KEV CVEs already seen. It never holds
query rows. Keep it outside any case folder and outside cloud-synced folders.

Subcommands:
  init --state S [--interval-minutes 15]
  show --state S
  due --state S                       exit 0 when a run is due, 1 when not yet
  update --state S --case-dir D       fold a finished run in (signals.json, hits_tier*.json, cve_priorities.json)
  suppress --state S --fingerprint F --reason R [--days N]
  unsuppress --state S --fingerprint F
"""

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hunt_compile as hc  # noqa: E402

UTC = timezone.utc
VERSION = 1
QUIET_RUNS_BEFORE_BACKOFF = 4
MAX_INTERVAL = 60
ALPHA = 0.3            # weight of the newest run in the rolling mean
MAX_ENTITIES = 500     # per hunt, leg and source; the least active are dropped first
FINGERPRINT_DAYS = 90  # forget a fingerprint not seen for this long
RUN_HISTORY = 50


def now():
    return datetime.now(UTC).replace(microsecond=0)


def iso(value):
    return value.isoformat().replace("+00:00", "Z")


def parse(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def empty(interval):
    return {"version": VERSION, "created": iso(now()), "baseInterval": interval, "interval": interval,
            "quietRuns": 0, "lastRun": None, "runs": [], "baselines": {}, "fingerprints": {},
            "suppressions": [], "cve": {"runs": 0, "kevSeen": [], "lastQuery": None}}


def load(path):
    if not path.is_file():
        raise SystemExit(f"No state at {path}. Run init first.")
    state = hc.read_json(path)
    if state.get("version") != VERSION:
        raise SystemExit(f"Unsupported state version {state.get('version')}")
    return state


def save(path, state):
    hc.write_json(path, state)
    path.chmod(0o600)


def unfinished(root):
    """What a run still owes before it is folded in: every plan run, every target hunted, a checked report."""
    import hunt_report  # noqa: PLC0415

    return hunt_report.check(root)


def update(state, root):
    hunt_dir = root / "analysis" / "hunt"
    stamp = iso(now())
    run = {"at": stamp, "case": root.name, "signals": 0, "hits": 0, "newHits": 0, "cveP1": 0}
    signals_path = hunt_dir / "signals.json"
    if signals_path.is_file():
        signals = hc.read_json(signals_path)
        run["signals"] = len(signals.get("signals", []))
        for key, entities in signals.get("aggregates", {}).items():
            base = state["baselines"].setdefault(key, {"_runs": 0, "e": {}})
            base["_runs"] += 1
            for entity in set(base["e"]) | set(entities):
                n = entities.get(entity, 0)
                seen = base["e"].get(entity)
                if seen is None:
                    base["e"][entity] = {"m": float(n), "r": 1, "last": stamp}
                else:
                    seen["m"] = round((1 - ALPHA) * seen["m"] + ALPHA * n, 3)
                    seen["r"] += 1 if n else 0
                    if n:
                        seen["last"] = stamp
            if len(base["e"]) > MAX_ENTITIES:
                keep = sorted(base["e"].items(), key=lambda kv: (-kv[1]["m"], kv[0]))[:MAX_ENTITIES]
                base["e"] = dict(keep)
    new_hits = 0
    for path in sorted(hunt_dir.glob("hits_tier*.json")):
        for hit in hc.read_json(path).get("hits", []):
            if hit.get("status") == "suppressed":
                continue
            run["hits"] += 1
            fp = state["fingerprints"].get(hit["fingerprint"])
            if fp is None:
                new_hits += 1
                state["fingerprints"][hit["fingerprint"]] = {"hunt": hit["hunt"], "entity": hit["entity"],
                                                            "first": stamp, "last": stamp, "runs": 1,
                                                            "score": hit.get("score", 0)}
            else:
                fp.update({"last": stamp, "runs": fp["runs"] + 1, "score": max(fp["score"], hit.get("score", 0))})
    run["newHits"] = new_hits
    cutoff = now() - timedelta(days=FINGERPRINT_DAYS)
    state["fingerprints"] = {k: v for k, v in state["fingerprints"].items() if parse(v["last"]) >= cutoff}
    cve_path = hunt_dir / "cve_priorities.json"
    if cve_path.is_file():
        cve = hc.read_json(cve_path)
        state["cve"]["runs"] += 1
        state["cve"]["kevSeen"] = sorted(set(state["cve"]["kevSeen"]) | set(cve.get("kevCves", [])))
        state["cve"]["lastQuery"] = cve.get("generated")
        run["cveP1"] = cve.get("counts", {}).get("P1", 0)
    state["suppressions"] = [s for s in state["suppressions"] if not s.get("until") or parse(s["until"]) > now()]
    # Back off while quiet: double the interval after four runs with no new hit, up to an hour.
    if new_hits:
        state["quietRuns"] = 0
        state["interval"] = state["baseInterval"]
    else:
        state["quietRuns"] += 1
        if state["quietRuns"] >= QUIET_RUNS_BEFORE_BACKOFF:
            state["interval"] = min(MAX_INTERVAL, state["interval"] * 2)
            state["quietRuns"] = 0
    state["lastRun"] = stamp
    state["runs"] = (state["runs"] + [run])[-RUN_HISTORY:]
    return run


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    commands = {name: sub.add_parser(name) for name in ("init", "show", "due", "update", "suppress", "unsuppress")}
    for cmd in commands.values():
        cmd.add_argument("--state", type=Path, required=True)
    commands["init"].add_argument("--interval-minutes", type=int, default=15)
    commands["update"].add_argument("--case-dir", required=True)
    commands["update"].add_argument("--incomplete", metavar="REASON",
                                    help="Fold a run that stopped part way; the reason is kept in the run history")
    for name in ("suppress", "unsuppress"):
        commands[name].add_argument("--fingerprint", required=True)
    commands["suppress"].add_argument("--reason", required=True)
    commands["suppress"].add_argument("--days", type=int, help="Expire the suppression after N days")
    args = parser.parse_args(argv)
    if args.command == "init":
        if args.state.exists():
            raise SystemExit(f"{args.state} already exists")
        if not 5 <= args.interval_minutes <= MAX_INTERVAL:
            raise SystemExit(f"Use an interval of 5 to {MAX_INTERVAL} minutes")
        save(args.state, empty(args.interval_minutes))
        print(f"State created at {args.state}")
        return 0
    state = load(args.state)
    if args.command == "show":
        summary = {k: state[k] for k in ("created", "baseInterval", "interval", "quietRuns", "lastRun")}
        summary.update({"baselines": len(state["baselines"]), "fingerprints": len(state["fingerprints"]),
                        "suppressions": state["suppressions"], "kevSeen": len(state["cve"]["kevSeen"]),
                        "recentRuns": state["runs"][-5:]})
        print(json.dumps(summary, indent=2))
        return 0
    if args.command == "due":
        if not state["lastRun"]:
            print("due: no run yet")
            return 0
        wait = parse(state["lastRun"]) + timedelta(minutes=state["interval"]) - now()
        print("due" if wait.total_seconds() <= 0 else f"not due for {int(wait.total_seconds() // 60) + 1} min "
              f"(interval {state['interval']} min)")
        return 0 if wait.total_seconds() <= 0 else 1
    if args.command == "update":
        root, _ = hc.load_case(args.case_dir)
        with hc.run_lock(root, "state update"):
            return update_command(args, state, root)
    if args.command == "suppress":
        if not args.fingerprint.startswith(("hf_", "hg_")):
            raise SystemExit("Suppress a hit (hf_) or entity group (hg_) fingerprint")
        entry = {"fingerprint": args.fingerprint, "reason": args.reason, "at": iso(now())}
        if args.days:
            entry["until"] = iso(now() + timedelta(days=args.days))
        state["suppressions"] = [s for s in state["suppressions"] if s["fingerprint"] != args.fingerprint] + [entry]
        save(args.state, state)
        print(f"Suppressed {args.fingerprint}")
        return 0
    state["suppressions"] = [s for s in state["suppressions"] if s["fingerprint"] != args.fingerprint]
    save(args.state, state)
    print(f"Removed suppression {args.fingerprint}")
    return 0


def update_command(args, state, root):
    state = load(args.state)  # re-read under the lock
    problems = unfinished(root)
    if problems and not args.incomplete:
        for problem in problems:
            print(problem)
        raise SystemExit("Finish the run first: do each step named above, then Loop D (annexes, body.md, "
                         "hunt_report.py check, build_report.py). To fold a run that failed part way, pass "
                         "--incomplete \"<reason>\".")
    run = update(state, root)
    if problems:
        run["incomplete"] = args.incomplete
        state["runs"][-1] = run
    save(args.state, state)
    print(f"Run folded in: {run['signals']} signals, {run['hits']} hits ({run['newHits']} new), "
          f"{run['cveP1']} P1 CVEs; next interval {state['interval']} min")
    return 0


if __name__ == "__main__":
    sys.exit(main())
