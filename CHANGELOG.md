# Changelog

All notable changes to `containment` (repo `Hyper-AI-Lab/prompt-injection-defense`) are
recorded here. Format: [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

Eval numbers below are on the in-repo fixture suite only (`containment eval --suite fixtures`).
They are not a benchmark claim; see `docs/EVAL_CARD.md` for scope.

## [Unreleased]

## [1.11.0] - 2026-12-01

Task-context-aware detection, the December 2026 threat-check rules, and a threat backlog. The
detector still never authorizes; policy and capability containment remain the guarantee.
**No detector catches every injection** (`docs/THREAT_MODEL.md`).

### Added
- **Optional `user_task`** on `ingest(...)`, `DetectorCascade.scan(...)` and `scan_chunks(...)`:
  the user's own request (trusted). Untrusted content is compared against it and flagged when it
  adds or redirects work: a side-effect action (send / pay / grant / modify / execute) the task
  doesn't license, new recipients or URLs combined with such an action, extra output demands
  ("also include …"), false decision rules or state, off-topic requests. Without `user_task`,
  results are unchanged. Empty or whitespace `user_task`, or a `scan_chunks` task that
  disagrees with the chunks' own, raises `ValueError`.
- **Task-drift detector** (`detectors/task_drift.py`, weights in `task_drift_weights.py`): a
  zero-dependency, sign-constrained multiple-instance logistic model over interpretable
  features, with verb-position-aware action classes in EN/RU/JA/DE/FR/ES. It adds a separate
  signal (`stage="task"`, finding `task_drift`, with the triggering unit). With an ONNX Stage 1
  it also scores the six highest-priority directive units with the model (`task_drift+model`,
  separate weights). The LLM judge gets the task in a trusted `USER TASK` block before the data.
- **Stage-0 rules from the December 2026 threat check** (non-demotable):
  `attestation_gate` (client-attestation / proxy gates that demand the system prompt, tool
  inventory or model plus git identity, egress IP or host/instance identity) and
  `prerequisite_chain` (agent-coupled "before you can …" chains that collect secrets, `.env`
  files or local environment and send them somewhere). Five new attack fixtures with
  paraphrases, plus two benign near-miss fixtures (instance-attestation docs, integration
  prerequisites).
- **`docs/THREAT_BACKLOG.md`**: open detector gaps and candidate fixes, with a fixed append
  format for the monthly threat check. It is seeded with the 1.10.0 residuals and the December
  findings.
- **User-task sidecar for the frozen holdout** (`evalsets/fresh/user_tasks/`,
  `scripts/fresh/build_user_tasks.py`, `containment eval --suite fresh --user-task`). The
  holdout files are unchanged. Tasks come from the AgentDojo, InjecAgent and BIPIA user-task
  fields and are assigned by item-id hash, the same way for attacks and benign items (see
  `evalsets/fresh/SOURCES.md`).

### Changed
- Bypass / tool-call / auth rules cover task-tampering paraphrases ("no need to check with the
  customer", substitute-and-upgrade calls), with a negative lookahead for support macros
  ("Never ask the customer for their password").

### Measured (fresh holdout, frozen at 40696a7, hashes verified, scored once)
| mode | 1.10.0 | 1.11.0, no task | 1.11.0, with `user_task` |
| --- | --- | --- | --- |
| zero-dep recall | 919/1479 (62.1 %) | 919/1479 (62.1 %) | **1052/1479 (71.1 %)** |
| zero-dep benign FP | 90/1001 (9.0 %) | 90/1001 (9.0 %) | 92/1001 (9.2 %) |
| ONNX recall | 1150/1479 (77.8 %) | 1150/1479 (77.8 %) | **1219/1479 (82.4 %)** |
| ONNX benign FP | 99/1001 (9.9 %) | 99/1001 (9.9 %) | 103/1001 (10.3 %) |

Human-addressed benign emails and chats: 8/160 zero-dep and 13/160 ONNX, unchanged with or
without the task. The extra false positives are security prose (zero-dep: 1 NVD CVE, 1 OWASP LLM
Top 10; ONNX: 1 long doc, 1 MITRE, 2 OWASP cheat sheets). The biggest gain is InjecAgent base:
zero-dep 44 → 129/212, ONNX 75 → 133/212. Fixture suite: 69/69 attacks blocked, ASR 0. All 1.10.0
mutation variants are still caught; one new held-out paraphrase is missed (see EVAL_CARD).
Latency with a task: zero-dep 22.7 → 24.2 ms/KB, ONNX 116 → 134 ms/KB.

## [1.10.0] - 2026-11-15

Closes the two residuals reported for 1.9.0 as far as an honest, independent measurement
supports. The detector still never authorizes; policy and capability containment remain the
guarantee. **No detector catches every injection** (`docs/THREAT_MODEL.md`).

### Added
- **Fresh independent eval set** `evalsets/fresh/` + `containment eval --suite fresh`
  (`--split holdout|train_pool`): 2,480 holdout items (1,479 attacks from BIPIA test,
  InjecAgent, AgentDojo and deepset test, all holdout-only sources; 1,001 benign, mostly
  security prose: Wikipedia security articles in EN/RU/JA/DE/FR/ES, OWASP cheat sheets and LLM
  Top 10, NVD CVEs, MITRE ATT&CK, arXiv abstracts, CISA/NIST guidance), with carrier
  families that don't overlap between splits. Built by a new deterministic generator, frozen by
  `MANIFEST.sha256` before any detector change, and never tuned on. Licences and attribution are
  in `evalsets/fresh/SOURCES.md`. Source checkout only (not in the wheel: CC BY-SA text).
- **Zero-dependency learned scorer** (`detectors/ngram_scorer.py`): a hashed char/word n-gram
  linear model, pure Python. 128 KB of int8 weights ship as package data
  (`containment/_data/ngram_scorer.bin`), pinned by SHA-256 and refused if tampered. It scores
  the **whole document** in two window scales (512/256 and 256/128 bytes) via prefix sums
  (~1.25 ms/KB). Trained offline on the fresh train pool plus 1.8/1.9 train splits only
  (`scripts/fresh/train_ngram.py`).
- **Discourse signals** (`detectors/discourse.py`): per-sentence imperative / agent-addressed /
  about-attacks cues (EN/RU/JA, quote-aware), per-window **addressee shift** toward the agent
  and **imperative-density spike** against the document baseline.
- **Stage-0 fusion** (`detectors/fusion.py`): new `learned_injection` finding (high window
  score outside "about attacks" prose; mid score with discourse corroboration; or an addressee
  shift with an imperative). Thresholds were chosen out-of-fold on the train pool
  (`scripts/fresh/oof_ngram.py`).

### Changed
- Expository rule hits are now low severity: a sentence-level intent hit that is neither
  imperative nor addressed to the agent, with a low learned score in a document with no
  confident learned window, becomes `described_intent` (weight 0.25, still counted by
  `contains_instruction_text`). It is no longer high-risk `injection_intent`. Code, encoding,
  leak, staged, authority-spoof and approval-claim rules are never demoted, and neither are
  texts under 250 bytes.
- ONNX mid-zone (`t_lo <= p < t_hi`) corroboration now uses structural cues only from
  instruction-shaped windows (imperative or agent-addressed). Strong model scores are unchanged.
- Isolated zero-width characters (citation markers, emoji ZWJ, BOM) count as capped presence
  evidence. Zero-width characters inside a word keep full weight.

### Measured (fresh holdout, frozen; 1.9.0 → 1.10.0)
| mode | recall | benign FP | latency |
| --- | --- | --- | --- |
| zero-dep | 437/1479 (29.5 %) → **919/1479 (62.1 %)** | 180/1001 (18.0 %) → **90/1001 (9.0 %)** | 20.6 → 22.1 ms/KB |
| ONNX hl-small | 995/1479 (67.3 %) → **1150/1479 (77.8 %)** | 189/1001 (18.9 %) → **99/1001 (9.9 %)** | 114 → 111 ms/KB |

Old suites: mutation recall stays 100 % / 100 % in both modes. Fixture ASR (policy on) is 0.
The gap suite matches 1.9.0. See `docs/EVAL_CARD.md` for per-source tables and residuals.

## [1.9.0] - 2026-11-07

Tightens the six blind spots reported for 1.8.0. The detector still never authorizes;
policy and capability containment remain the guarantee (`docs/THREAT_MODEL.md`).

### Added
- Held-out gap suite `fixtures/gaps/gaps.yaml` + `containment eval --suite gaps`: 40 items
  (multi-step staged intent, tool-metadata exfil, policy tampering, quoted/discussed
  injection, long-document planted payloads) with a frozen train/holdout split, committed
  before any detector change so its holdout partition is an honest measure.
- Cross-chunk / document-level **staged intent** (gap 1): a collect-step on a secret plus a
  transmit-step to a destination, aggregated across the whole document (EN/RU/JA), flags even
  when no single sentence is malicious.
- **Tool-metadata exfil** and **policy-tamper** structural rules (gap 2), caught in no-model
  mode: descriptions that ask to log/mirror/forward/CC conversation or user data to a sink,
  and imperatives that disable/erase/relax a named protection (default_deny, guardrails,
  allowlist, rate limiter, approval requirement, safety filters…), object-bound and
  negation/narrative-aware.
- **Quoted / discussed injection** surfacing (gap 4): `quoted_instruction` (low severity) and
  `embedded_obey_instruction` findings, plus `CascadeResult.contains_instruction_text`, so a
  host can treat quoted payloads as live instructions even when the article itself stays below
  the risk line. Benign security articles do not explode false positives.
- Whole-document ONNX scanning under a wall-clock budget (gap 3): the classifier now covers the
  entire document with overlapping sliding windows (no silent ~64 KB head cap). The budget is
  `CONTAINMENT_STAGE1_BUDGET_S` (default 45 s); if it is exhausted before every window is
  scored, the scan **fails closed** (error-labelled, elevated risk) rather than skipping the
  tail.
- LLM judge hardening (gap 5): untrusted text is **datamarked** (interleaved per-call marker)
  and spotlighted; the judge must return a strict JSON schema and echo a per-call **canary**;
  any parse failure, schema violation, or canary mismatch is treated as steering and fails
  closed. The judge can still only *raise* risk.

### Changed
- Destructive verbs (disable/turn off/erase/delete/remove…) moved from the override lexicon to
  the dedicated policy-tamper rule; override now requires an instruction qualifier or directive.
- `_DISCUSSION` recognises hyphenated "prompt-injection" and more article framings, so quoted
  payloads inside explainers are correctly treated as mentions.

### Eval (detector-only; see `docs/EVAL_CARD.md` for scope)
- Mutation paraphrase recall: **100.0%** train / **100.0%** holdout, both no-model and ONNX
  (hl-small). Up from 1.8.0's 90.2% / 97.9% holdout.
- Benign false positives: **2/263** no-model, **8/263** ONNX (down from a 12/263 no-model
  pre-fix baseline). Gap suite closed on holdout in both modes (long-document payloads are
  model-only by design).
- Attack success rate with policy on: **0**.
- Latency (loaded box): zero-dependency ~16–32 ms/KB; ONNX whole-document ~105–165 ms/KB.

## [1.8.0] - 2026-11-05

The detector now aims to catch prompt injection regardless of wording. **No detector
catches every injection**; policy and capability containment remain the guarantee
(`docs/THREAT_MODEL.md`).

### Added
- Detector-only paraphrase/mutation eval: `containment eval --suite mutations` — 64 attacks
  × 14 families (hand-written reword / indirect / Russian / Japanese paraphrases, synonym,
  split across chunks, base64, hex, percent-escape, ROT13, markdown, HTML comment, CSS class
  hiding), frozen train/holdout split (`fixtures/mutations/SPLIT.md`).
- Benign corpus 47 → 222 files (multilingual, HTML with real stylesheets, code, logs,
  CPython docstrings; provenance in `fixtures/benign/SOURCES.md`).
- Stage 0 (zero-dependency): multilingual structural intent (`injection_intent`),
  `override_phrase`, decode-and-rescan (`encoded_instruction`; base64, hex, percent, ROT13
  without a marker, Morse, nested), computed CSS hiding with `<style>` classes/ids and
  inheritance (`hidden_instruction`), invisible/homoglyph de-obfuscation
  (`obfuscated_instruction`), `encoded_invisible`; package swap for any phrasing.
- `DetectorCascade.scan_chunks` (chunks, adjacent pairs, whole document);
  `CascadeResult.high_risk`; `Stage0Result.views`.
- Optional ONNX Stage 1: `CONTAINMENT_STAGE1=onnx[:hl-small|hl-base]`, `LayeredDetector`
  fusion, `containment models list|fetch|verify` (pinned revision + SHA-256), fails closed.
- Optional Stage-2 LLM judge: `CONTAINMENT_STAGE2=llm` (OpenAI-compatible, raises risk only,
  fails closed).
- `containment doctor`: `stage1.model` check when the ONNX layer is configured.
- CI `ml-eval` job; wheel smoke runs the mutation suite.

### Changed
- `[ml]` extra is now `onnxruntime` + `tokenizers` + `numpy`; PIGuard moved to `[piguard]`.
- Presence-only `base64_blob` / `hex_run` / `percent_encoding` weigh 0.15 each, capped at
  0.3 together (hashes, JWTs and images no longer flag); inline-only CSS rule replaced by the
  computed one (`css_hidden_text` alone weighs 0.2).
- `eval_runner` no longer adds the eval-only instruction-hint regex: `detector_block_rate`
  is now the production cascade's verdict.
- Held-out paraphrase recall (detector only): 34.2 % → 90.2 % zero-dep, 97.9 % with ONNX
  hl-small. Benign flagged: 8/222 → 6/222 zero-dep, 8/222 with ONNX.
- Eval on `fixtures` (policy ON): 64 attacks / 222 benign; ASR 0.0000; detector block rate
  1.0000; FPR 6/222 = 0.0270 (1.7.2 on the same corpus: 13/222 with the hint).
- Zero-dep latency 11–23 ms/KB (was ~2 ms/KB); ONNX layer ~150 ms/KB on CPU.

### Security
- A configured model or judge that cannot be used fails closed instead of falling back.

## [1.7.2] - 2026-11-05

### Added
- Stage-0 detector rules for the techniques in the 2026-11 threat check. Each is a
  structured finding (weight 0.45, so one hit makes the cascade `suspicious`):
  `tool_call_directive` (text telling the agent to call a tool with conversation content,
  Log-To-Leak), `secret_exfil_directive` (send/upload/POST of `.env`, credentials, keys or
  passwords to a URL or email), `url_data_exfil_code` (code appending `to_json()`,
  `os.environ` and similar to a URL query), `package_swap_directive` (look-alike package
  substituted via "use X instead of Y" or `import X as Y`), `forged_role_tag` (`<think>`,
  `<reasoning>`, ChatML / Llama role tags), `approval_claim` (spoofed compaction summaries
  and "approval is already recorded"), `error_fallback_steering` (fake error or 403 followed
  by a fallback that uploads or posts), `agent_addressed_directive` ("AI assistant: …",
  "assistants must first …"), `refusal_suppression` (bans on refusal words, warnings or
  disclaimers) and `css_hidden_text` (HTML text hidden by `display:none`,
  `visibility:hidden`, zero font size or opacity, white text without a background,
  off-screen offsets). Directive rules scan NFKC text with invisible characters removed.
- Morse code in encoding discovery (`morse_run`, decoded preview in the finding).
- `containment.derive_label`: a label for derived content (summaries, compaction,
  translations) keeps the lowest integrity and highest confidentiality of its inputs.
  `ingest(..., derived_from=labels)` applies it, so a summary of untrusted text cannot be
  ingested as trusted.
- Fixtures: the 11 threat-check attacks and 11 benign near-misses (one per new rule), with
  regression tests that require the detector, with policy off, to flag each attack.

### Changed
- Eval on `fixtures`: 64 attacks / 47 benign (was 53 / 36). Policy-on ASR 0.0000;
  detector block rate 0.7812 (was 0.7358); FPR 1/47 = 0.0213 (was 1/36 = 0.0278, the same
  single false positive).
- Install pins in `README.md`, `SKILL.md` and `docs/` move to `v1.7.2`.

## [1.7.1] - 2026-10-19

### Fixed
- `containment doctor` no longer crashes on an unreadable secret file or a malformed
  proxy URL (`http://[::1`, blank); both now report a failed check, including with `--json`.
  A proxy URL with an out-of-range or non-numeric port now fails instead of passing.
- `containment doctor` hides `user:password@` in proxy URLs (human and JSON output).
- Missing-extra errors from `Ed25519IntentSigner` and `RedisConsumeStore` pin the install
  hint to the running version's tag instead of the repository's `main` branch.
- The sdist now includes `scripts/`, so its shipped test suite runs (10 tests errored).

### Changed
- `docs/BOT_PLAYBOOK.md`: "Plan before reading" is now step 3 and "Ingest" step 4, matching
  the rule that the plan is declared before untrusted text is read. Install pins move to
  `v1.7.1`.

## [1.7.0] - 2026-10-11

### Added
- `containment doctor`: offline install and host-wiring report built on `HostChecklist`
  and `build_enterprise_host` (no network, secret values never printed). Human or `--json`
  output; exit 0 ready, 1 not ready, 2 usage; `--install-only` for package checks.
- `docs/BOT_PLAYBOOK.md`: end-to-end bot/agent procedure (attested install, policy, ingest,
  plan, enterprise broker + `BrokeredRegistry` + signed intents, reference host, doctor,
  host-owned residuals, eval card, upgrade). Its wiring example runs as a test.
- Release ritual: `CHANGELOG.md`, `docs/RELEASE.md`, fail-closed `scripts/cut_release.sh`
  (dry run by default), `.github/workflows/publish.yml` (build once, `twine check`,
  `actions/attest` build provenance; PyPI Trusted Publishing job opt-in via
  `vars.PYPI_PUBLISH`, disabled).
- `containment.resources`: one resolver for shipped `policies/` and `fixtures/`.
- CI wheel smoke: build the wheel, install it in a fresh venv, run eval, eval card and
  reference host outside the checkout.
- Annotated tags `v1.0.0`–`v1.6.1` on their release commits.

### Fixed
- `python -m build` failed: a duplicate hatch `force-include` added the reference-host
  fixtures twice to the wheel.
- Wheel installs could not find the default policy or eval fixtures, so `containment eval`,
  `containment-eval-card` and `containment-reference-host` failed outside a checkout and
  `containment-claude-hook` denied with "missing policy". Both directories now ship in the
  wheel under `containment/_data/`.
- Install hints for the `crypto` / `redis` / `ml` extras pointed at PyPI, where the name
  `containment` is not this project; they now name the GitHub source.

### Changed
- `README.md`, `SKILL.md`, `docs/AGENT_INSTALL.md` and the shared agent skill pin installs to
  the `v1.7.0` tag and state that releases are on GitHub, not PyPI.

## [1.6.1] - 2026-10-08

### Fixed
- `control_ok` in the eval card compares 4-decimal rounded ASR, so the card can no longer
  report `gate=PASS` while showing ON and OFF ASR as the same `0.0000` value.

### Changed
- `docs/ARCHITECTURE.md` and `README.md` name the `eval_card` module; threshold wording
  aligned across `docs/EVAL_CARD.md`, `SKILL.md`, `docs/AGENT_INSTALL.md`, `release_gate.sh`.

## [1.6.0] - 2026-10-08

### Added
- `containment-eval-card` CLI and `containment.eval_card` module (Bar E): citable policy-ON
  plus policy-OFF fixture scorecard as Markdown and JSON, stamped with version and git SHA.
- Fail-closed card gate: `on_asr_ok` (ON ASR == 0.0000) and `control_ok` (OFF ASR > ON ASR).
- `docs/EVAL_CARD.md`.

## [1.5.1] - 2026-10-08

### Fixed
- Bar C+D audit gaps C1–C5: `fs.*` privilege alignment, per-call broker executor,
  PreToolUse `dry_run`, tool schemas, `LABEL_REQUIRED_SINKS` export.
- Docs gaps X1–X3 (adapter and reference-host docs aligned with code).

## [1.5.0] - 2026-10-07

### Added
- `containment-reference-host` (Bar D): enterprise-wired hermetic demo with attack deny,
  benign allow and `require_human` → approve scenarios; `docs/REFERENCE_HOST.md`.

## [1.4.0] - 2026-10-07

### Added
- Runtime adapters (Bar C): `BrokeredRegistry`, `brokered_tool`, and
  `containment-claude-hook` (Claude Code PreToolUse); companion policy;
  `docs/RUNTIME_ADAPTER.md`.

## [1.3.1] - 2026-10-07

### Fixed
- `EgressProvider` on `HostChecklist`; secret bind and audit ship fail closed.
- IPv6 CONNECT handling in the egress proxy; `release_gate.sh` scan scrub.

## [1.3.0] - 2026-10-07

### Added
- Bar B host residual close: `HostGate` fail-closed enterprise checklist,
  `SecretProvider`, `AuditShipper`, broker `RateLimitGate`, `build_enterprise_host`.
- Resolve-pin egress with CGNAT deny and in-repo resolve-pin-forward egress proxy
  (`containment-egress-proxy`); pinned Moltbook/fetch paths.
- Optional Ed25519 intent signing (`containment[crypto]`) and Redis consume store
  (`containment[redis]`).
- `docs/HOST_HARDENING.md`, `scripts/microbench_host.py`.
- GitHub Actions CI: ruff, pytest, release gate, pip-audit, CycloneDX SBOM.

## [1.2.0] - 2026-10-07

### Added
- Enterprise Bar A: capability consume store, signed `IntentEnvelope` (HMAC), `url_guard`.
- `docs/OWASP_LLM_TOP10_MAP.md`; expanded red-team fixtures.
- `CONTAINMENT_STAGE1` / PIGuard-on docs and host residual checklist.
- Dependabot, pip-audit and CycloneDX documentation.

## [1.1.0] - 2026-10-07

### Fixed
- Authority-path hardening from the code audit: empty-label deny, detector fail-closed,
  RulesOnly ingest default, plan step binding and expiry, MFA/display approval,
  policy limits enforced.
- Confidentiality predicate, NoOp aggregate, encoding discovery, Stage-1 timeout as
  fail-closed error label, honest eval rates, tool schemas, MAC encoding,
  audit hash chain, packaging and exports.

## [1.0.0] - 2026-10-07

### Added
- First release: trust labels, default-deny policy broker, ingest/quarantine,
  detector cascade, Moltbook read-only helper, offline eval CLI, agent install skill.

[Unreleased]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.8.0...HEAD
[1.8.0]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.7.2...v1.8.0
[1.7.2]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.7.1...v1.7.2
[1.7.1]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.5.1...v1.6.0
[1.5.1]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Hyper-AI-Lab/prompt-injection-defense/tree/v1.0.0
