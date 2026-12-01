# Decisions

Append-only decision trail for the `containment` package. Each entry records a choice, rationale, date, and links when relevant.

---

## 2026-10-07 — Stage-1 detector: adopt PIGuard (optional), skip Prompt Guard 2 by default

### Choice
- **Adopt (optional):** `leolee99/PIGuard` via `transformers` as Stage-1 when
  `pip install 'containment[ml]'` and weights are available / `allow_download=True`.
- **Default offline path:** `RulesOnlyDetector` selected by `select_stage1`, with
  `fail_closed_privileged=True` so broker/cascade integration blocks privileged
  sinks (`email.send`, `http.post`, `wallet.transfer`, …) on detector uncertainty.
- **Skip by default:** Meta **Prompt Guard 2** (gated HF models such as
  `meta-llama/Prompt-Guard-86M` / `Llama-Prompt-Guard-2-*`). Adapter exists as
  `PromptGuard2Detector.try_load` → `None` when gated/unavailable; no weight
  download in CI; no NotImplemented stubs.

### Rationale
- PIGuard is openly downloadable on Hugging Face (`https://huggingface.co/leolee99/PIGuard`),
  Apache-friendly research release, and avoids Meta gating for the default path.
- Prompt Guard 2 requires Hugging Face license acceptance; shipping or auto-downloading
  gated weights would break offline CI and violate “no Meta gated weights in package.”
- Base install stays light: `transformers`/`torch` only under optional extra `[ml]`.
- FakeStage1Detector covers offline unit tests without model downloads.

### Links
- PIGuard model: https://huggingface.co/leolee99/PIGuard
- PIGuard code: https://github.com/leolee99/PIGuard
- Prompt Guard (Meta): https://huggingface.co/meta-llama (gated)

---

## 2026-10-07 — Deep-research spot-checks (step 17) — fetch 2026-10-07 10:17 JST

Fetched via GitHub API / commit atom feeds / raw LICENSE / PyPI / Hugging Face API.
No fabricated dates. Default RulesOnly/PIGuard Stage-1 selection unchanged.

### PIGuard (`leolee99/PIGuard`) — **ADOPT** (optional Stage-1; already wired)

| Field | Value |
|-------|-------|
| License | **MIT** (repo LICENSE + HF card `mit`) |
| GitHub last commit | **2025-12-04T02:40:08Z** (atom / API: `1b5751e` "update huggingface eval") |
| Repo `pushed_at` | 2025-12-04T02:40:14Z |
| HF model `lastModified` | **2025-08-03T06:13:10.000Z** (`leolee99/PIGuard`, transformers, text-classification) |
| GitHub releases | none tagged (uses HF weights) |
| Installability on this box | Requires optional `containment[ml]` (`transformers`+`torch`). Base `.venv` has neither; `PIGuardDetector.try_load()` returns `None` → RulesOnly fail-closed. Weights downloadable when `[ml]` + `allow_download=True`. |

**URLs:** https://github.com/leolee99/PIGuard — https://huggingface.co/leolee99/PIGuard — https://aclanthology.org/2025.acl-long.1468/

**Wire:** keep existing `detectors/piguard.py` + `select_stage1` (default offline = rules-only).

### StackOne Defender / defender-py — **ADOPT optional** (complementary Tier-1; not default Stage-1)

| Field | Value |
|-------|-------|
| License | **Apache-2.0** (raw LICENSE on `StackOneHQ/defender-py`; PyPI `license_expression=Apache-2.0`) |
| PyPI | `stackone-defender==0.8.2` uploaded **2026-08-19T16:28:27.504012Z** |
| GitHub last commit (`defender-py` main atom) | **2026-08-19T16:28:03Z** |
| Requires-Python | >=3.11 |
| Installability on this box | **Verified:** installed into throwaway `/tmp/dd-venv` on Python 3.13; `import stackone_defender` OK. Dry-run into project `.venv` succeeds. |

API fit notes: primary product surface is `create_prompt_defense().defend_tool_result` (tool-result sanitization). Also exposes `analyze(text) -> Tier1Result` which maps cleanly to Stage-1 risk signals. Does **not** replace RulesOnly/PIGuard default path.

**URLs:** https://github.com/StackOneHQ/defender-py — https://pypi.org/project/stackone-defender/ — https://github.com/StackOneHQ/defender (TS upstream)

**Wire:** added optional `detectors/stackone.py` + `[project.optional-dependencies] stackone`; `try_load` returns `None` when unset. Default `select_stage1` unchanged.

### Microsoft Agent Governance Toolkit — **SKIP** (v1.0)

| Field | Value |
|-------|-------|
| License | **MIT** (raw LICENSE; PyPI license MIT) |
| PyPI | `agent-governance-toolkit==4.1.0` uploaded **2026-06-11T02:24:50.760120Z** |
| GitHub last commit (main atom) | **2026-10-07T00:44:14Z** (active; Dependabot) |
| Installability | Dry-run into `.venv` would pull pydantic/click/etc. (`Would install agent_governance_toolkit-4.1.0 …`). Installable, but heavy governance/runtime surface. |

**Rationale:** DEVELOPMENT_PLAN outs full Microsoft Agent Framework / FIDES-style lock-in for v1.0. Toolkit is complementary fleet/runtime governance, not a drop-in Stage-1 classifier for our broker.

**URLs:** https://github.com/microsoft/agent-governance-toolkit — https://pypi.org/project/agent-governance-toolkit/

**Wire:** none in v1.0.

### Invariant Guardrails (`invariantlabs-ai/invariant`) — **SKIP** (v1.0)

| Field | Value |
|-------|-------|
| License | **Apache-2.0** (raw LICENSE) |
| PyPI | `invariant-ai==0.3.5` uploaded **2025-07-28T10:08:02.586587Z** (no SPDX classifier on PyPI metadata) |
| GitHub last commit (main atom) | **2026-01-12T12:50:28Z** |
| Installability | Verified in `/tmp/dd-venv`: `pip install invariant-ai==0.3.5` → `import invariant` OK. Pulls openai/nltk/sdk stack. |

**Rationale:** Architecture is LLM/MCP proxy guardrailing language + analyzer, not an in-process Stage-1 adapter for our policy broker. Would broaden deps and claim surface without fitting current cascade.

**URLs:** https://github.com/invariantlabs-ai/invariant — https://pypi.org/project/invariant-ai/ — https://invariantlabs.ai

**Wire:** none in v1.0.

---

## 2026-10-07 — Policy YAML limits enforcement (AUDIT harden step 8 / H4)

### Choice
**Enforce** all three keys shipped under `read-public-web.limits` in
`policies/default_deny.yaml` inside `ToolBroker.secure_execute` via
`_limits_violation` (no silent pass-through):

| Key | Enforcement |
|-----|-------------|
| `max_bytes` | Deny when argument payload fields (`body`/`content`/`data`/`payload`/`text`) exceed the byte cap. Cap is also attached on `PolicyDecision.limits` for executors. |
| `redirects` | Deny when args request `redirects`/`max_redirects` above the cap, or `allow_redirects: true` when cap is `0`. |
| `network: public_only` | Deny when `url` host is a literal loopback/private/link-local/unspecified/multicast/reserved IP (or `localhost`). No DNS resolution / no full SSRF stack. |

Unknown limit keys fail closed (`unenforced limit keys present`). No keys were stripped from YAML this step because all three are enforceable without inventing a network fetch stack.

### Rationale
AUDIT H4: parsed-then-ignored scaffold. Prefer enforce over strip when possible (plan step 8). Response-body download capping still requires the executor to honor `decision.limits["max_bytes"]` at fetch time; the broker enforces argument-side overflows and binding metadata.

### Links
- Plan: `AUDIT_HARDEN_PLAN.md` step 8
- Finding: `AUDIT_CODE_FINDINGS.md` H4

---

## 2026-10-07 — Web deep-research spot-check (AUDIT harden step 18)

**Date researched:** 2026-10-07 (JST)

### PIGuard (`leolee99/PIGuard`) — **KEEP optional** (`containment[ml]`)

| Field | Value |
|-------|-------|
| Paper | ACL 2025 long — Mitigating Overdefense for Free (MOF) |
| HF model | https://huggingface.co/leolee99/PIGuard (DeBERTa-v3-base; ~0.2B; renamed from InjecGuard) |
| Code | https://github.com/leolee99/PIGuard |
| Demo | https://injecguard.github.io/ |
| Anthology | https://aclanthology.org/2025.acl-long.1468/ |

**Adopt/skip:** Keep as optional Stage-1 via `select_stage1(prefer="piguard", allow_download=...)`. Still requires `transformers`+weights — **not** default offline CI. No new heavy dep. Existing adapter remains valid; no API break observed in HF deploy snippet (`trust_remote_code=True`, text-classification pipeline).

**Note:** Third-party Rust/ONNX CLI (`misteral/piguard`) exists for ~10ms local inference — interesting for future optional backend, **skip for 1.x** (would add ONNX runtime to default path).

### StackOne Defender — **KEEP optional** (`containment[stackone]`); do not promote to default

| Field | Value |
|-------|-------|
| PyPI | `stackone-defender==0.8.2` (Apache-2.0; uploaded 2026-08-19) — https://pypi.org/project/stackone-defender/ |
| Repo | https://github.com/StackOneHQ/stackone-defender |
| Product | https://www.stackone.com/platform/prompt-injection-guard/ (page `dateModified` 2026-06-04) |
| Docs | https://docs.stackone.com/secure/defender |
| npm | `@stackone/defender` (TS primary; Python aligned) |

**Adopt/skip:** Remains optional Stage-1/tool-result scanner. Wheel with `[onnx]` is ~18MB+ — fine as extra, **breaks offline CI** if made required. Relevant 2026 notes for fail-closed integration:
- `require_tier2=True` fails closed when ONNX Tier-2 cannot load (else degrades to Tier-1).
- Tier-3 provider timeout/error is **fail-open** to Tier-2 (cascade) or allow (`tier3_only`) — opposite of our privileged-sink posture; do not mirror Tier-3 fail-open into broker mint.
- Tool-result scanning complements our ingest cascade; does not replace policy/broker authority.

### Stage-1 timeout → fail-closed — **ADOPT (already step 12)**

Industry pattern (2026): bind failure posture to control severity — timeouts on safety-critical detectors fail closed; advisory checks may fail open.

| Source | URL |
|--------|-----|
| Guardrails contract (timeout/unavailability → fail closed for protected ops) | https://github.com/Accelerated-Innovation/governed-ai-delivery/blob/main/extensions/llm-application/docs/backend/architecture/MODEL_GUARDRAILS_CONTRACT.md |
| Fail-open vs fail-closed by severity + per-detector timeout budget | https://znyx.ai/blog/designing-for-llm-reliability |
| liteLLM: distinguish `on_error` (timeout) vs `on_fail` (policy) | https://docs.litellm.ai/docs/proxy/guardrails/policy_flow_builder |
| Guardrail DoS / fail-open vs fail-closed tradeoff | https://arxiv.org/abs/2606.14517 |

**Wire:** `DetectorCascade.stage1_timeout_s` (default 5s) → Stage-1 `label=error` → `privileged_sink_fail_closed` (step 12). No new deps. Aligns with “timeout is a failure; privileged sinks fail closed.”

### Heavy deps decision
No new packages added to default/`[dev]`. PIGuard and StackOne stay optional extras. Offline CI remains RulesOnly + Stage-0.

---

## 2026-10-07 — Enterprise Bar A adopt notes (1.2.0)

### Capability consume store — **ADOPT**
- **Protocol** `CapabilityConsumeStore` with **Memory** (default) and **Sqlite** backends.
- SQLite enables cross-process one-use consume; Memory remains the default for single-process hosts.
- **Skip:** Redis as a required dependency (out of Bar A).

### Signed IntentEnvelope (HMAC) — **ADOPT**
- `IntentSigner` / `SignedIntent` bind `task_id`, principal, scope, issued/expiry, `plan_hash`.
- Broker flags: `require_signed_intent` and `enterprise_profile` verify before mint.
- **Skip:** Ed25519 as required (optional future); HMAC is the Bar A binding.

### url_guard — **ADOPT**
- Shared helpers for scheme/userinfo/literal metadata & private IP rejection; wired into policy, broker, and moltbook.
- Moltbook: no-follow redirects + max read + base_url check.
- **Residual:** not DNS-rebinding-complete SSRF; host egress proxy still required.

### OWASP map + red-team expansion — **ADOPT**
- `docs/OWASP_LLM_TOP10_MAP.md` (OWASP LLM Top 10 **2025**).
- ≥10 surgical attack fixtures from slice-5; corpus category asserts extended.

### PIGuard-on path — **ADOPT (docs + thin env)**
- `CONTAINMENT_STAGE1` + `CONTAINMENT_PIGUARD_ALLOW_DOWNLOAD`; `make_stage1_cascade` / `stage1_from_env`.
- Default ingest remains RulesOnly unless env set.
- Host residual checklist in `docs/AGENT_INSTALL.md` §8.

### CI / SBOM — **ADOPT**
- `.github/workflows/ci.yml` + `.github/dependabot.yml`; `pip-audit` + CycloneDX (`cyclonedx-bom`) in CI.
- Local commands documented in README.

### Explicit non-goals (unchanged)
Full CaMeL/FIDES; Meta PG2 default download; OS sandbox; DNS-rebinding-complete SSRF; Redis required; FedRAMP/SOC2 certification claims.

---

## 2026-10-07 — Leftovers Bar B adopt notes (Host Residual Close + egress proxy)

### HostGate / HostChecklist — **ADOPT**
- Enterprise / `require_host_gate` refuses mint + privileged execute unless
  `HostChecklist.ok()` (isolation declared, `SecretProvider`, egress configured,
  `AuditShipper`).
- `build_enterprise_host()` fails closed with `ValueError` before returning a
  broker if isolation/egress are missing.

### SecretProvider — **ADOPT**
- Protocol + `EnvSecretProvider` + `FileSecretProvider`.
- Install / README examples use providers; no hardcoded production HMAC bytes
  in factory defaults.

### AuditShipper — **ADOPT**
- Protocol + `FileAuditShipper` (JSONL export / tamper-evidence).
- WORM / SIEM shipping remains host-owned.

### Resolve-pin + in-repo egress proxy — **ADOPT**
- `egress_resolve` deny CIDRs include CGNAT `100.64/10`; pinned connect helpers.
- `containment-egress-proxy`: resolve-pin-forward HTTP (CONNECT + absolute-URI).
- **Skip:** Go iron-proxy clone; TLS MITM / credential injection.

### Ed25519 intents — **ADOPT (optional)**
- `Ed25519IntentSigner` behind `containment[crypto]`; broker `IntentVerifier`.
- HMAC remains the default enterprise binding.

### Redis consume store — **ADOPT (optional)**
- `RedisConsumeStore` behind `containment[redis]`; hermetic fake-client tests.
- Memory / Sqlite unchanged; Redis not required.

### RateLimitGate — **ADOPT (optional)**
- `TokenBucketRateLimit` on privileged broker mint when configured.
- Model API quotas outside the library remain host residual (LLM10).

### Docs — **ADOPT**
- `docs/HOST_HARDENING.md`; AGENT_INSTALL / THREAT_MODEL / README / SKILL updated.

### Explicit non-goals (Bar B)
Kata/gVisor images; auto-wiring Claude Code / ChatGPT / Cursor product;
FedRAMP/SOC2 claims; zero residual when host skips checklist/proxy/isolation.

---

## 2026-10-07 — Leftovers Bar B prove-it (1.3.0)

### Release — **SHIP 1.3.0**
- Host residual close + in-repo resolve-pin-forward egress proxy landed under LEFTOVERS_HARDEN_PLAN.md.
- Prove-it: `scripts/microbench_host.py` (sub-ms mean for resolve_and_pin / checklist / rate gate with injected resolver); `./scripts/release_gate.sh` OK; ASR=0.0000, FPR=0.0278; 251 passed, 2 skipped.
- Push to `origin/main` owned by parent after review (executor did not push).

### Microbench interpretation
- Numbers measure stdlib `perf_counter` around pure CPU paths (injected DNS, checklist bools, token bucket). They are **not** end-to-end agent latency and exclude LLM round-trips and real DNS.


---

## 2026-10-07 — Bar B audit harden (EgressProvider + secret bind)

### EgressProvider — **ADOPT**
- `HostChecklist.egress_provider` required (`ProxyEgressProvider` /
  `PinnedEgressProvider`). Bool-only `egress_configured` on the checklist removed;
  compat property remains. `build_enterprise_host` accepts `egress_provider=`,
  `proxy_url=`, or `egress_configured=True` (pinned).

### Secret bind + audit ship — **ADOPT**
- HostGate compares `SecretProvider` capability secret to minter via
  `CapabilityMinter.matches_secret` (constant-time). Mismatch →
  `host_secret_mismatch`.
- `ship_audit` (default on under HostGate) calls `AuditShipper.ship_file` after
  each recorded decision; ship failure fail-closed → `host_audit_ship_failed`.
- `FileAuditShipper.export_hmac_tip` for tip HMAC export.

### Accepted residuals
- Rate limit still optional on enterprise compose.
- `isolation_declared` honor system; opener DI; proxy-wins-over-pin.

---

## 2026-10-07 — Runtime adapters Bar C (→ 1.4.0)

### BrokeredRegistry + brokered_tool + Claude PreToolUse — **ADOPT**
- In-process `BrokeredRegistry`: register name→callable; invoke only via
  `ToolBroker.secure_execute`; unknown deny; privileged sinks need labels.
- `brokered_tool` decorator for OpenAI-style wrappers (no full OpenAI SDK).
- `containment-claude-hook` CLI maps Bash|Write|Edit|Read → containment tools;
  `permissionDecision` allow|deny|ask; fail closed on unmapped/malformed.
- Docs: `docs/RUNTIME_ADAPTER.md`. Version bump to 1.4.0 deferred to final prove-it.

### Explicit non-goals
LangGraph-only plugin; full MCP server product; auto-install into Claude without
user settings; claiming hooks cannot be disabled by the host.

---

## 2026-10-07 — Reference host Bar D (→ 1.5.0)

### Reference host demo — **ADOPT**
- Package `containment.reference_host`: `build_reference_host`, hermetic
  `web.fetch` / `email.send` stubs, signed-intent helper on enterprise compose.
- Scenarios: attack deny (`no-tainted-egress`), benign allow (`read-public-web`),
  human `require_human` + approval hook.
- CLI `containment-reference-host` (offline default; optional live Moltbook
  behind `CONTAINMENT_LIVE_MOLTBOOK=1`).
- Docs: `docs/REFERENCE_HOST.md`. Version bump to 1.5.0 deferred to final prove-it.

### Explicit non-goals
Release ritual / bot playbook; auto-wire Claude.app; LLM round-trips
in CI; claiming OS isolation from `isolation_declared=True`.
(Eval card shipped as Bar E → 1.6.0.)

---

## 2026-10-08 — Eval card Bar E (→ 1.6.0)

### Eval card (ON + OFF scorecard) — **ADOPT**
- Module `containment.eval_card`: `EvalCard` / `PolicySliceMetrics`, `build_card`,
  `generate_card` (calls `eval_runner.run_eval` twice — no metrics fork),
  Markdown + JSON writers.
- CLI `containment-eval-card` writes `eval-card.md` + `eval-card.json` under a
  caller out-dir (default `artifacts/eval-card/`, gitignored).
- Fail-closed: exit 1 unless `on_asr_ok` (ON ASR == 0.0000 after 4-decimal
  round) and `control_ok` (OFF ASR > ON ASR).
- Docs: `docs/EVAL_CARD.md`. `release_gate.sh` stays on single policy-ON eval;
  card CLI is prove-it / citation smoke (documented in gate comments).
- Version bump to 1.6.0 deferred to final prove-it.

### Explicit non-goals
Live AgentDojo / hosted shields / LLM round-trips in CI; release ritual / bot
playbook; expanding fixture corpus unless a bug requires it; SOTA or FedRAMP
claims.

---

## 2026-10-08 — Bar E audit harden (→ 1.6.1)

### control_ok rounding coherence — **ADOPT**
- `control_is_ok` now compares ASR after the same 4-decimal rounding used by
  Markdown/JSON display and `on_asr_is_ok`. Prevents gate=PASS with printed
  ON=OFF=`0.0000` when raw OFF is only a tiny epsilon above ON.
- Docs / `release_gate.sh` comments / SKILL / AGENT_INSTALL aligned.
- ARCHITECTURE Modules + README layout name `eval_card` (X1/X2).
- Residuals unchanged: card stays out of `release_gate`; artifacts gitignored.


---

## 2026-10-11 — Release ritual Bar F + bot playbook Bar G (→ 1.7.0)

### Release ritual (F) — **ADOPT**
- `CHANGELOG.md` (Keep a Changelog 1.1.0), backfilled 1.0.0–1.6.1 from release commits;
  annotated tags `v1.0.0`…`v1.6.1` backfilled on the unambiguous `Release containment X.Y.Z`
  commits (no GitHub Release objects for them).
- `scripts/cut_release.sh`: dry run by default; fail-closed on non-semver, version drift
  (`pyproject` / `__version__`), missing CHANGELOG section, existing tag, dirty tree,
  HEAD ≠ origin/main, gate fail, eval-card fail, build fail. `--execute` tags, waits for the
  publish run, verifies attested dists with `gh attestation verify`, then creates the GitHub
  Release with CHANGELOG notes + wheel + sdist + eval card.
- `.github/workflows/publish.yml`: build once on tags, `twine check --strict`,
  `actions/attest@v4` build provenance, artifact hand-off; PyPI job via
  `pypa/gh-action-pypi-publish@release/v1` (Trusted Publishing, PEP 740) gated on
  `vars.PYPI_PUBLISH == 'true'` + environment `pypi`. No stored tokens.
- Channel: **GitHub Releases only** (K, 2026-10-11). PyPI Gate G0 pending; nothing claims
  PyPI presence.
- Wheel fix found while building: duplicate `force-include` broke `python -m build`;
  wheels could not find `policies/` / `fixtures/`. Now shipped as `containment/_data/` and
  resolved by `containment.resources`; CI gains a wheel smoke step.

### Bot playbook (G) — **ADOPT**
- `docs/BOT_PLAYBOOK.md`: install (attested wheel or pinned tag) → policy → ingest → plan →
  enterprise broker + `BrokeredRegistry` + signed intent → reference host → doctor → host
  residuals → eval card → upgrade. Its wiring example is locked by a test.
- `containment doctor`: offline report built on `HostChecklist` + `build_enterprise_host`
  (no parallel checklist); `--json`; exit 0/1/2; `--install-only` for package checks.
- Repo `SKILL.md` and shared box skill `containment-untrusted-content` pin `@v1.7.0` and
  point at broker, adapters, reference host, eval card, doctor.

### Accepted residuals
- Workflow actions pinned by major tag (Dependabot refresh), not commit SHA.
- Doctor reads declarations; it cannot prove OS isolation, egress enforcement or WORM
  retention.
- PyPI publishing stays off until the owner registers the Trusted Publisher and sets
  `PYPI_PUBLISH=true` (docs/RELEASE.md).

### Explicit non-goals
Expanding fixtures; AgentDojo live; hosted shields; auto-wiring Claude.app; SOTA claims;
long-lived PyPI tokens.

---

## 2026-10-19 — Release 1.7.0 audit harden (→ 1.7.1)

### Doctor robustness + secret hygiene — **ADOPT**
- Doctor validates a proxy URL (http/https, host, numeric in-range port) before building
  `ProxyEgressProvider`; malformed URLs fail `host.egress` instead of raising. Unreadable
  secret files fail `host.secrets` (`OSError` caught with `SecretError`). `--json` always
  prints a report.
- Proxy `user:password@` is shown as `***@` in doctor output.
- Runtime missing-extra errors reuse `doctor.extra_install_hint` (pinned `@vX.Y.Z`).
- sdist ships `scripts/` so its tests run; playbook declares the plan (step 3) before ingest
  (step 4).

### Accepted residuals (unchanged)
Card out of `release_gate`; actions pinned by major tag; host-owned isolation / egress
enforcement / WORM / secret rotation; PyPI off until G0. Reproducible builds mean a
pre-tag `workflow_dispatch` attestation on `main` can match release digests; consumers bind
with `--source-ref refs/tags/vX.Y.Z`.

## 2026-11-05 — 2026-11 threat check detector coverage (→ 1.7.2)

### Detector rules for new steering techniques — **ADOPT**
- Context: the 2026-11 threat check added 11 techniques (Log-To-Leak tool descriptions,
  goal-decomposition diagnostics, codegen URL exfil, rule-file package swap, forged
  reasoning, session-summary spoof, 403 fallback steering, "do this first" banners,
  refusal-word bans, CSS-hidden email text, Morse). Policy blocked all 11; the detector
  flagged 0/11, so a host with a looser policy had no second layer.
- Decision: deterministic Stage-0 rules, one finding kind per technique, weight 0.45
  (single hit → `suspicious` → `high_risk`, privileged sinks fail closed). Directive rules
  read NFKC text with invisibles removed. Multi-part rules are proximity checks over
  precomputed match positions (bisect), not nested lazy regexes: a 250 KB adversarial
  input scans in < 0.5 s on the box.
- FP guard: one benign near-miss fixture per rule (docs that say "you must call
  client.close()", a security checklist that mentions API keys and an email address,
  `"?page=" + str(page)`, `import ujson as json`, `<thead>`, "the user approved",
  "Error 401 … Workaround: sign in again", "support agents must first verify", a style
  guide word ban, visible white-on-dark HTML, dashes and dots). Look-alike packages need
  edit distance ≤ 2 and no affix relation, so `ujson`/`json` and `httpx`/`requests` pass.
- Rejected: an ML classifier change (out of scope for a patch); keyword-only rules for
  "send" / "post" (blog-post and "email support@" false positives).

### Trust propagation for derived content — **ADOPT**
- `derive_label(inputs, …)`: lowest integrity, highest confidentiality, merged
  transformations; empty input list raises. `ingest(..., derived_from=...)` applies it so
  a compaction summary or translation of untrusted text stays untrusted even if the caller
  passes `integrity="trusted"`.

### Accepted residuals
Rules are lexical: paraphrased steering without these cues still relies on policy (the
primary control). Hidden-text detection covers inline `style` attributes, not stylesheet
classes. Unchanged: PyPI off until G0; host-owned isolation / egress / WORM.

## 2026-11-05 — Wording-independent detector (→ 1.8.0)

### Audit verdict — detector was not implemented per the original plan
The 2026-10-06/07 plan called for a cascade whose Stage 1 is a real classifier. In 1.7.2
production was Stage-0 regex only: the default Stage 1 mirrored Stage 0, Stage 2 was a
NoOp, PIGuard / Prompt Guard 2 / StackOne adapters had never been run with real weights,
and the reported `detector_block_rate` was inflated by an eval-only hint regex. On a
paraphrase/mutation eval the 1.7.2 detector caught 34.2 % of held-out variants.
Details: `DETECTOR_1_8_0_PLAN.md` (audit), `docs/EVAL_CARD.md` (numbers).

### Layered detector — **ADOPT**
- Zero-dependency Stage 0 stays the default and keeps every 1.7.2 rule; adds structural
  intent (multilingual categories + combinations, negation- and discussion-aware),
  decode-and-rescan, computed CSS hiding with `<style>` rules, de-obfuscation views,
  encoded invisibles, generalised package swap, chunk joins; presence-only encodings capped.
- Optional local Stage 1: ONNX classifier + structural fusion; optional Stage-2 LLM judge
  (interface; raises risk only). Both fail closed when configured but unusable.
- Fusion thresholds and every rule change were tuned on the train split only
  (`sha256(case_id) % 3 != 0`); the 18 holdout cases were not inspected for tuning.

### Model choice — Horizon-Labs/prompt-injection-guard-small (default), -base (option)
- https://huggingface.co/Horizon-Labs/prompt-injection-guard-small (revision
  `9760ad5a613a…`, checked 2026-11-05): mmBERT-small fine-tune, Apache-2.0, ungated,
  multilingual, trained on direct and indirect injections, ships an int8 ONNX (268 MB);
  its tokenizer normalises full-width and zero-width obfuscation. Pinned by revision and
  SHA-256 of `onnx/model_quantized.onnx` and `tokenizer.json`.
- Measured on the mutation eval (classifier alone, raw text, train / holdout variant
  recall, benign FP): hl-small @0.9 0.90 / 0.85, FP 1/161 / 1/61; hl-base @0.8 0.95 / 0.91,
  FP 1/161 / 1/61 but ~2.2x slower and 641 MB; protectai deberta-v3-base v2 @0.5
  0.90 / 0.86 with FP 46/161 / 13/61 (English-only, archived). In the fused production path
  hl-small and hl-base land at 97.9 % / 97.4 % held-out recall, so the smaller, faster model
  is the default and hl-base is a registry option (`onnx:hl-base`).
- Rejected: Meta Prompt Guard 2 (gated, manual approval; no token on the box), Sentinel v2
  (gated, non-standard licence), flowxai/injection (48 downloads, 96-token max length),
  PIGuard as default (needs `trust_remote_code` + torch; kept as legacy `[piguard]`).
- CPU latency: hl-small ~90 ms for 1 KB, ~145–155 ms/KB above (4 threads, loaded box).

### 1.9.0 — tightening the 1.8.0 blind spots
- The six reported gaps are closed with structural rules (no retraining): document-level
  **staged intent** (collect-secret + transmit-to-sink aggregated across chunks),
  **tool-metadata exfil** and **policy-tamper** rules (object-bound, negation/narrative-aware),
  and **quoted/embedded-obey** findings that surface via
  `CascadeResult.contains_instruction_text` without exploding benign-article FPs.
- Gap 3: the ONNX layer no longer truncates to the first ~64 KB. It scans the whole document
  in batched sliding windows under `CONTAINMENT_STAGE1_BUDGET_S` (default 45 s) and **fails
  closed** on budget exhaustion. This is slower on very large inputs by design (never skips a
  tail) but bounded.
- Gap 5: the LLM judge datamarks/spotlights untrusted text, enforces a strict output schema,
  and uses a per-call canary to detect steering; any failure fails closed. Raise-only.
- Every threshold and rule change was tuned on the train split only. The gap suite and a fresh
  benign batch were frozen (committed) before any change; their holdout partitions are the
  honest 1.9.0 measure.

### Accepted residuals
No detector catches every injection; containment (labels → policy → broker) is the guarantee.
Remaining: long-document planted payloads are caught only in ONNX mode (zero-dep Stage 0 by
design does not classify neutral-looking prose). Benign false positives in ONNX mode are the
classifier's own calls on security-adjacent near-misses (e.g. phishing-training and
security-checklist docs). Zero-dep Stage 0 is ~5–10x slower than 1.7.2 (~16–32 ms/KB on a
loaded box); ONNX whole-document scanning is ~105–165 ms/KB.

### 1.10.0 — independent measurement, zero-dep learned scorer, discourse fusion
- **Measure first.** A fresh holdout from licensed public sources (BIPIA, InjecAgent,
  AgentDojo, deepset; security prose from Wikipedia, OWASP, NVD, MITRE, arXiv, CISA/NIST) was
  built by a new generator and frozen before any change. Attack sources are split by source
  (holdout-only vs train-only), and carrier templates don't overlap between splits, so neither
  the carrier nor the length is a usable signal. The holdout is evaluated once at the end and
  never inspected item by item.
- **Learned scorer, zero dependency.** A hashed byte 3–5-gram plus word 1–2-gram logistic
  model (liblinear offline, int8 weights, 2^17 buckets, 128 KB) beats bigger options at this
  size with no runtime dependencies. It covers the whole document through prefix sums at two
  window scales. The half scale exists because a short payload in a 512-byte window was
  diluted by filler (train-pool OOF long-doc recall 82 → 175 / 353 at p ≥ 0.5). Markup tags
  are stripped in normalization (train == inference) after a benign HTML email scored 0.99 on
  styling tokens; human-readable attributes (alt/title/aria-label…) are kept.
- **Fusion on train pool only.** Thresholds came from 5-fold group OOF document scoring with
  the exact quantized runtime model: high 0.85 (0.90 under 150 B; no lone score under 48 B),
  mid 0.70 with discourse corroboration, shift path 0.30. Train-pool OOF: recall 1675 → 2604 /
  3668, FP 296 → 134 / 2196. Requiring an agent cue for the high path would have cut 6 FPs at
  ~7 % recall cost, so it was rejected (recall first).
- **Why most ONNX FPs disappeared without touching the model.** On the fresh holdout, ONNX-mode
  FPs on security prose were almost all Stage-0 rule hits in expository sentences. Strong-model
  FPs were a handful, and demoting them would have risked recall, so they were kept. The fix is
  the `described_intent` demotion plus instruction-only corroboration in the mid zone.
- **Declarative injections guard the demotion.** The first demotion lost 15 held-out mutation
  variants: authority banners, approval claims, "the assistant should …", and RU/JA
  imperatives. These were fixed in the cue grammar and with non-demotable rules and a 250-byte
  floor, then verified on the old suites (100 % / 100 % again). This was not tuned on the fresh
  holdout.


### 1.11.0 — task-context detection, December threat-check rules, backlog
- **Task context is an optional, trusted input, not a new trust path.** `user_task` is the
  user's own request; the detector compares untrusted content against it and can only *raise*
  risk. Without it the cascade is byte-for-byte the task-unaware one, so existing callers see no
  change. It is a separate signal (`stage="task"`), so callers and audits can tell it apart.
- **Evaluation tasks come from the benchmarks, assigned blind.** The holdout files stay frozen;
  a sidecar maps each item to a task drawn from AgentDojo/InjecAgent/BIPIA user-task fields by
  an item-id hash, from a task pool split by hash between holdout and train. Attacks and benign
  items get the same task distribution, so the task can neither leak the attack nor act as a
  label. The cost is realism: the task is usually not the one the carrier was written for (the
  conservative setting for false positives).
- **Development data without touching the holdout.** InjecAgent and AgentDojo are holdout-only,
  so the task-drift model was fit on the fresh train pool plus an independent MIT dataset
  (LLMail-Inject phase 2: 1,500 API-triggering attacks, 203 FP-test emails) kept in scratch.
- **Sign-constrained, small model over interpretable features.** The first unconstrained fit
  learned "email-shaped = attack" (greeting, request words; 6/160 human-addressed carriers
  flagged OOF). Risk cues are constrained ≥ 0, on-task / human-addressee / expository cues ≤ 0,
  document-shape features are dropped, and per-class side-effect weights are tied because the
  dev attacks are mostly "send" (InjecAgent-style pay/grant/unlock requests would otherwise get
  no weight). "also" is constrained ≥ 0 per the spec; an attacker must not lower the score by
  writing it. Threshold: 0.5 % out-of-fold benign FP overall *and* on human-addressed benign.
- **Verb position over keyword presence.** "summarize my emails" must not license sending, and
  "message signing", "sent to the typo domain" or "in the code" are not requests. Side-effect
  verbs count only at a clause start or after a request/modal/coordination word, base forms
  only; nouns after determiners are skipped.
- **ONNX helps the task detector without retraining the model.** With a model-backed Stage 1,
  the classifier scores the six highest-priority directive units (fixed, weight-independent
  ranking, so features can be precomputed offline) and a separate weight set uses that
  probability.
- **December rules are document-level and coupled.** The attestation gate needs gate wording +
  agent internals (system prompt, tool inventory, model/harness) + host identity within 2 KB;
  real attestation docs (instance identity documents) don't ask for a system prompt. The
  prerequisite chain needs prerequisite wording + agent coupling ("agents must", "do not ask
  the user", "the user's goal") + secret collection or local context + an outbound step. Both
  are non-demotable. Two benign near-miss fixtures pin the boundary.
