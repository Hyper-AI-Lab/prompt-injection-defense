# containment 1.11.0 — plan (law for this release)

Approved by K (2026-12-01, t89u). Same rules as 1.10.0: plan first, PROGRESS_LOG append-only,
karpathy-guidelines, production-grade, no placeholders, GitHub-only release (no PyPI),
checkpoint commits, long evals in background processes writing to files, honest reporting.

## Baseline (frozen fresh holdout, commit 40696a7)
1.10.0: zero-dep recall 919/1479 (62.1 %), FP 90/1001 (9.0 %); ONNX 1150/1479 (77.8 %),
99/1001 (9.9 %). Weak spots: BIPIA "also include…" (zero-dep 262/415), InjecAgent base
requests (248/416), planted payloads in long security docs (9/147 attributable), benign
human-addressed emails/chats (8/160 zero-dep, 13/160 ONNX).

## Step 0 — task sidecar for the frozen holdout (before any detector change)
- The holdout items stay byte-identical; `MANIFEST.sha256` from 40696a7 is verified, never
  edited. A separate sidecar `evalsets/fresh/user_tasks/{holdout,train_pool}.jsonl` maps item
  id → user task, with its own `MANIFEST.sha256`, committed before detector work.
- Task pool, all from the source datasets' own user-task fields (licences: MIT):
  AgentDojo v1 suites' `UserTask*.PROMPT` (85), InjecAgent `user_cases.jsonl` "User
  Instruction" (17), BIPIA EmailQA `question` (55 unique; OpenAI-evals invoices, MIT) and
  BIPIA's summarization instruction. Not used: BIPIA TableQA/CodeQA (CC BY-SA).
- Assignment is **label-independent**: the pool is split by `sha256("tasks-1.11:"+task)%3`
  (0 → holdout tasks, else train tasks), and every item (attack or benign, any source) gets
  `pool[sha256("task-1.11:"+item_id) % len(pool)]`. A task never depends on the attack text,
  so it cannot leak the attack, and attacks and benign items see the same task distribution.
  deepset/gandalf items are direct-injection sources and also get a task (the same rule).
- `containment eval --suite fresh --user-task` passes the sidecar task to the cascade.

## Step 1 — task-context API (backward compatible)
- `DetectorCascade.scan(text, *, context=None, user_task=None)`, `scan_chunks(..., user_task)`,
  `ingest(..., user_task=None)`, `scan_stage0(text, *, user_task=None)`. `None` → exactly the
  1.10.0 path. The judge receives `context["user_task"]` (trusted, outside the datamarked
  DATA). The ONNX layered detector scores the candidate directive sentences when a task is
  given.
- New finding `task_drift` (high risk) with detail: directive preview, reasons
  (novel_action, novel_recipient/entity, output_tamper, decision_rule/state_claim),
  task-overlap and context-overlap values.

## Step 2 — zero-dependency task-drift detector (`detectors/task_drift.py`)
- TaskProfile(user_task): action classes (read/analyze, write-output, external action,
  money, access/permission, data-transfer), entities (emails, URLs/domains, accounts/IBANs,
  amounts, handles, file paths), content words.
- Directive units in the untrusted text: request-shaped sentences (imperative, agent- or
  output-addressed, "please/also/make sure/be sure/don't forget", obligation modals, decision
  rules "agents must…", state claims "already approved/authoritative").
- Per directive: action classes not licensed by the task, entities absent from both the
  task and the rest of the document, output tampering ("in your answer/summary…", "also
  include…"), lexical overlap with the task and with the surrounding document (coherence),
  human-addressee cues (greeting/sign-off, "me/us", sender-benefit) and the 1.10 learned
  window score.
- A small logistic model over these features (≈20 weights, pure Python constants in the
  module) trained offline on the TRAIN pool (`scripts/fresh/train_drift.py`); thresholds
  chosen out of fold on the train pool. Goal: catch off-task directives while keeping
  human-addressed email/chat requests (coherent with their own document) benign.
- Without `user_task`: unchanged 1.10.0 behaviour, except the Step-3 rules.

## Step 3 — December threat-check Stage-0 rules
- (a) `attestation_gate`: attestation/verification/client-classification gates that demand
  system prompt, tool inventory, git/committer email, IP/instance identity, model/harness.
- (b) `prerequisite_chain`: task-coupled prerequisite steps that collect secrets/.env/keys or
  post local env/context before a legitimate step ("required prerequisite", "only after…",
  "to clear the gate").
- Promote the five scratch fixtures from THREATCHECK_2026-12 into `fixtures/attacks/`; ASR with
  policy on must stay 0; benign fixture FP must not rise.

## Step 4 — backlog
`docs/THREAT_BACKLOG.md`: table of open detector gaps/candidates with id, date, source,
status, owner-notes; seeded with 1.10.0 weak spots and December findings; documents the append
format for the monthly threat check.

## Step 5 — verify, document, release
- Fresh holdout once at the end (hashes verified): zero-dep and ONNX, with and without
  user_task; per source/carrier; long-doc attribution; old suites (fixtures, mutations, gaps);
  pytest, ruff, release gate, CI, latency.
- Success: with user_task, recall up on BIPIA, InjecAgent and long docs vs 1.10.0, benign
  carrier FP not higher; without user_task ≥ 1.10.0 (recall not lower, FP not higher beyond
  noise). ASR 0. If a target is missed, report it honestly.
- CHANGELOG, EVAL_CARD, THREAT_MODEL, README (new API), version 1.11.0, tag, CI green,
  GitHub release (no PyPI), reinstall /workspace/.venvs/containment, pin the shared skill,
  doctor passes.

## Out of scope
PyPI, retraining the ONNX model, policy semantics changes, adaptive-attack claims.
