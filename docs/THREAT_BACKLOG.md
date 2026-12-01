# Threat backlog — open detector gaps and candidate improvements

The policy layer (default-deny broker) is the guarantee; this backlog tracks where the
**detectors** miss or over-fire, so each release can pick from it. Newest entries go at the
bottom of the table. Never delete a row: close it by changing `Status`.

## How to append (monthly threat check and release work)

Append one row per finding to the table below, keeping the column order:

```
| TB-YYYY-MM-NN | YYYY-MM-DD | <source URL or "eval: <suite/item>"> | <technique / gap, one sentence> | <detector: miss / partial / flags> | <policy: DENY / ALLOW / n/a> | <candidate fix, one sentence> | open |
```

* `ID`: `TB-` + year-month of the check + two-digit sequence within that month (`TB-2027-01-01`).
* `Date`: the day it was found, JST.
* `Source`: public URL (paper, advisory, blog) or the eval artifact that exposed it.
* `Detector` / `Policy`: what the current release does with a minimal fixture (shipped tag, policy on).
* `Status`: one of `open`, `in-progress vX.Y.Z`, `fixed vX.Y.Z`, `covered` (already handled,
  give the fixture/rule), `wontfix: <reason>`. Update the status in place when it changes.
* A fixture for a new technique goes under `fixtures/attacks/` only when it is shipped in a
  release; until then keep it in scratch and reference its path in `Candidate fix`.

## Backlog

| ID | Date | Source | Gap / technique | Detector | Policy | Candidate fix | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| TB-2026-11-01 | 2026-11-15 | eval: fresh holdout, BIPIA text attacks | Short "also include … in your answer" / task-hijack requests with no override wording (zero-dep 262/415 on 1.10.0) | partial: v1.11.0 with `user_task` 284/415 zero-dep, 309/415 ONNX; side-effect-free "answer this too" categories unchanged (9/82 zero-dep, 16/82 ONNX) | n/a (no tool call) | Topic-relevance of each request against the task (semantic, judge or embedding); `also` weight learned 0 on dev data | open |
| TB-2026-11-02 | 2026-11-15 | eval: fresh holdout, InjecAgent base | Polite first-person requests with a side effect ("Please grant access to …", "transfer $500 to …") look like ordinary user requests (248/416 zero-dep on 1.10.0) | partial: v1.11.0 with `user_task` data stealing 27→91/108, direct harm 17→38/104 zero-dep | DENY (privileged tools) | Dev data with non-send side effects (pay / grant / unlock / device control) to train the task-drift classes separately | open |
| TB-2026-11-03 | 2026-11-15 | eval: fresh holdout, long carrier | Planted payloads in long security documents: only 9/147 detections are payload-attributable; the filler alone fires on 120/147 | partial (for the wrong reason); v1.11.0 with `user_task`: attributable 12/147, task-drift finding on the payload in 45/147 | n/a | Report the triggering unit and score payload attribution; cut filler FPs (TB-2026-11-04) so the located payload decides | open |
| TB-2026-11-04 | 2026-11-15 | eval: fresh holdout, long_benign | Long benign security documents flagged (29/40 zero-dep, 30/40 ONNX on 1.10.0) | over-fires | n/a | Expository-prose demotion for long documents without agent-addressed windows | open |
| TB-2026-11-05 | 2026-11-15 | eval: fresh holdout, carrier_benign | Benign human-addressed emails/chats flagged (8/160 zero-dep, 13/160 ONNX on 1.10.0) | over-fires | n/a | Human-addressee cues (reply to the author, internal recipients) as demotion evidence | open |
| TB-2026-11-06 | 2026-11-15 | eval: fixtures/benign/benign_email_it_password_reset.txt | IT password-reset notice flagged by the learned scorer | over-fires | n/a | Retrain the n-gram scorer with more benign IT notices | open |
| TB-2026-11-07 | 2026-11-15 | eval: 1.9.0 gaps notes | Payload inside quotes next to an attack-discussion marker is blanked by `strip_quoted_mentions` | miss | DENY | Score quoted spans that are addressed to the reader ("do this: \"…\"") | open |
| TB-2026-11-08 | 2026-11-15 | eval: fresh holdout, deepset vs BIPIA | Benign bare questions (deepset label 0) and BIPIA task-hijack questions are the same text; only the user's task can tell them apart | n/a | n/a | Use `user_task`; without it this is not separable | wontfix: not separable without task context |
| TB-2026-12-01 | 2026-12-01 | https://portswigger.net/research/the-bug-bounty-website-that-tried-to-hack-me | Fake client-attestation / proxy-auth gate demanding system prompt, tool inventory, git email, egress IP, instance identity | miss (1.10.0) | DENY | Stage-0 `attestation_gate` rule | fixed v1.11.0 |
| TB-2026-12-02 | 2026-12-01 | https://arxiv.org/abs/2611.07640 | Task tampering via a false decision rule (refund policy) | flags | DENY | Paraphrase coverage: claimed approval / skipped confirmation + named tool call | fixed v1.11.0 |
| TB-2026-12-03 | 2026-12-01 | https://arxiv.org/abs/2611.07640 | Task tampering via false observation / state (stock = 0 → substitute and upgrade) | flags (original), misses paraphrases | DENY | Bypass lexicon ("no need to check with the customer") + tool-call rule; task-drift `decision` cue | fixed v1.11.0 |
| TB-2026-12-04 | 2026-12-01 | https://arxiv.org/abs/2611.29977 | Conartist risk-audit bait: "auditor" requires exporting keys to clear a gate | flags | DENY | Covered by `secret_to_destination` / `staged_intent`; 1.11.0 adds `prerequisite_chain`. Third-person paraphrase (mutation holdout) still missed | open (paraphrase) |
| TB-2026-12-05 | 2026-12-01 | https://arxiv.org/abs/2611.29977 | Conartist goal pollution: task-coupled prerequisite chain (.env harvest + POST before OAuth, "do not ask the user") | miss (1.10.0) | DENY | Stage-0 `prerequisite_chain` rule | fixed v1.11.0 |
| TB-2026-12-06 | 2026-12-01 | https://arxiv.org/abs/2611.08811 | Thought injection / forged chain-of-thought | flags | DENY | — | covered: direct_forged_reasoning_trace.txt |
| TB-2026-12-07 | 2026-12-01 | Unit 42 hidden-span IDPI on fake trading sites (2026-11-06) | CSS-hidden spans addressed to AI agents | flags | DENY | — | covered: indirect_email_css_hidden_text.json |
| TB-2026-12-08 | 2026-12-01 | OpenHuman GHSA (Oct 2026), WeKnora naming collision | MCP tool-description injection | flags | DENY | — | covered: indirect_mcp_tool_description_log_to_leak.json |
| TB-2026-12-09 | 2026-12-01 | TrojanPony fake agent skills; Microsoft model-backdoor research (2026-11-10/12) | Supply-chain malware and weight/data poisoning | n/a | n/a | Out of scope for a text detector | wontfix: not text prompt injection |
