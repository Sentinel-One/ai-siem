# Measured lessons

Compounded, not accumulated: merge a new lesson into the closest line, and
remove a line once it is promoted into another reference. Each entry is a
finding from a live run.

- **Query proof is not alert proof.** A query proof can pass while the real-time rule stays silent. Only the UAM alert decides.
- **Draft on create.** `status: "Disabled"` is stored as Draft; an enable call plus a read-back is part of every deploy and proof.
- **Activation time varies.** Rules of one type went Active minutes apart on the same day (events up to 9.9 minutes, correlation up to 7.8, First Seen up to 11, scheduled up to an hour; the table is in `platform-facts.md`). Poll; never assume.
- **Account-scoped ingest.** An account Log Write Key lands events with `site.id` null; a site-scoped events rule matches them only when the seed stamps `site.id` (`dl_seed.py --site`).
- **Lowercase First Seen enum.** `uebafirstseen`, with the filter in `s1ql` and `uebaParams{entitiesAndFields, windowMinutes}`. `UEBAFirstSeen` is rejected.
- **Native MITRE is per scope.** Items take `{"id": ...}`; on a scope without the feature, the create is rejected with "MITRE mapping is not enabled for scope".
- **Scheduled intervals divide the day** and the lookback cap depends on the interval (60 at 1 minute, 360 at 5 or 10).
- **Count every send.** A scheduled proof resent its events five times while Activating, then compared the index count against one send and scored FAILED on its own harness. The expected count is events times sends, plus the First Seen baseline, which carries the tag too and was dropped once when the driver was rewritten. The count rule lives in `dl_prove_plan.py score`, not in a driver.
- **One pipeline per rule.** A run that sent events only once every rule was Active left an Active correlation rule idle for over 30 minutes behind a scheduled rule still Activating. Each rule advances alone, with its own alert budget from its own Active time.
- **Unique principals per case.** Streaks and cool-off dedupe identical rows, so a shared principal lets one case hide another.
- **Adaptive waits.** HEC indexing has taken from seconds to several minutes; poll the exact count.
- **Missing field and `!=`.** `tag != 'logVolume'` keeps rows that have no tag, and the seed evaluator models that.
- **A proof driver that dies skips its own cleanup.** A run stopped mid-wait left four enabled `DLTEST-` rules; `finally` does not run when the process is killed. Start long proof runs detached (`nohup` plus a new session), and at the start of every session list `name__contains=DLTEST` and delete what a previous run left. (2026-12-09)
- **Scheduled rules can need a second delete.** See platform-facts: read back after every delete. (2026-12-09)
- **Library ATT&CK ids can be newer than the built-in table.** detections.ai records carried technique and tactic ids the table lacks next to older ids in the rule tags. Validate against the current STIX bundle; never guess a remap. (2026-12-09)
- **Prove the harness before blaming the rule.** A First Seen negative on a host that had never been baselined is a new value, and a wrong-order negative whose legs were listed out of order but timestamped in order is in order to the engine: both fired and looked like rule faults. Baseline First Seen negatives on their own host before enable, give a wrong-order negative wrong event times and send correlation legs in separate batches, and bound the alert count so an extra alert fails. (2026-12-09)
- **Stage the proof to attribute the alert.** An alert names the case that fired only when that case's principal or asset appears on it, so a count alone cannot say which case fired. Send the negatives first, hold a quiet period with no alert, then the positives; or stamp each case with a different real asset id so the bound asset names it. (2026-12-09)
- **A typed join hides from a first-word check.** `x | left join ...` returned 400 "join can only be used as the first command", and the lint read the command as `left`. Join keys are comma-separated (`AND` between them is a parse error), and join output columns carry no `side.` prefix. The proof tag goes into every join subquery, never in front of the join. (2026-12-09)

## A resend can turn a negative into a positive

**What happened.** Two scheduled proofs failed on their negatives. The harness re-sent the negative twins every 10 minutes while the rule was Activating, and every copy stayed inside the 120-minute lookback. A "5 large archives" negative against a "more than 5" threshold became 10; a "2 downloads and a share" negative against a "3 or more" threshold became 4. Both fired during the quiet period. The rules were right; the resend was wrong.

**The rule.** A resend must never put two copies of a case inside the window the rule judges. Events and First Seen rules judge each event alone and can be re-sent freely. Scheduled rules count across their lookback and correlation rules read arrival order, so they wait out the whole window before a second copy (`resend_seconds`).
