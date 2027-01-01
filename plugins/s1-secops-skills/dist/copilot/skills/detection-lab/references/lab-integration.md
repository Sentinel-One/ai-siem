# Working with the Detection Intelligence Lab

The Detection Intelligence Lab is a browser app for detection engineering. This
skill fills in the stages the Lab reports as "Not available in Lab", and runs
the Lab's own engine for the Detection Diff.

## Division of work

| Workflow stage (Lab numbering) | Lab | This skill |
|---|---|---|
| 0 Check existing coverage | Records the analyst's check | Runs it: lists the tenant's rules with `isLegacy=false` and compares them with the behaviour |
| 1 Describe the behavior | Scenario definition | Behaviour statement and design card (L0, L3) |
| 2 Discover relevant telemetry | Catalog suggestions, marked not verified | Field coverage and value probes on the tenant (L2) |
| 3 Build a candidate PowerQuery | Not available in Lab | Writes, lints and builds the payload (L3 to L5) |
| 4 Validate against historical data | Records the analyst's status | Runs the backtest on the tenant (L6) |
| 5 Explore correlations | Explore view on fixtures | Correlation rule design and alert proof |
| 6 Evaluate workload and tuning | Detection Diff on labeled fixtures | The same Detection Diff, through `lab_bridge.mjs`, on event-level tenant results, with an enforced gate and exit status (L7). Grouped counts go to `dl_compare.py aggregate`, labelled aggregate-only; native alerts to `dl_alerts.py`; the change itself to `dl_tune_gate.py` |
| 7 Recommend detection placement | Records the analyst's choice | Rule-type decision with a reason (L4), and placement from the backtest: alert, tuned alert, correlation signal or investigation aid (`dl_placement.py`, `placement.md`) |
| 8 Produce an analyst review | Review export | Review packet with ledger and alert proof (L10) |

## Rules of co-existence

- **One engine.** Detection Diff and the workflow report come from `window.DetectionLabCore`, the Lab's engine, bundled verbatim as `assets/lab-core.html` and loaded by `lab_bridge.mjs` the way the Lab's tests load it. `--lab <file>` runs another copy of the Lab instead.
- **Statuses stay honest across both.** The Lab marks external work "Recorded by analyst (not verified)". Evidence the skill produced on a tenant is reported in the skill's packet with its query id or alert id. It is not written into the Lab as if the Lab had executed it.
- **No real data in a repository.** Tenant results stay in the user's ignored working folder (`proof-runs/`). Fixtures in this folder are synthetic.
- **No new dependencies.** Python scripts use the standard library; `lab_bridge.mjs` uses Node built-ins only.
- **The Diff only takes event-level input.** `lab_bridge.mjs` refuses rows without the id field, aggregates and empty results (exit 2), so the engine never reports a comparison of counts as complete.
- **Tests.** `node --test detection-lab/tests/` loads the bundled engine and checks the bridge and its gate.
