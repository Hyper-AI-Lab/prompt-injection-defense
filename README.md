# prompt-injection-defense

Python package **`containment`**: production **prompt-injection defense** for LLM agents (labels, default-deny policy broker, quarantine extract, detectors).


**Honest claim (not a proof):** this library does **not** make models “injection-proof.”
It constrains *authority*: even if malicious text influences a model, untrusted data
cannot acquire privileges by itself; privileged tool calls must pass a default-deny
reference monitor; irreversible actions require exact independent authorization.

## Threat model (summary)

| In scope | Out of scope |
| --- | --- |
| Untrusted content (web, email, Moltbook, docs) steering tool use | Adaptive attack immunity guarantees |
| Tainted data reaching privileged sinks (`email.send`, `http.post`, …) | Replacing OS sandbox / network egress controls |
| Detector failure / missing weights failing closed for privileged tools | Shipping gated model weights inside the package |
| Typed extract without tools (quarantine) | Full CaMeL / FIDES runtime ports |

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Host residual close (Bar B)

Enterprise hosts should use `build_enterprise_host()` plus
[docs/HOST_HARDENING.md](docs/HOST_HARDENING.md): `HostChecklist` / HostGate,
`SecretProvider`, `EgressProvider`, `AuditShipper`, resolve-pin helpers, and optional
`containment-egress-proxy` (resolve-pin-forward; not TLS MITM). Optional
Ed25519 (`[crypto]`), Redis consume store (`[redis]`), and `RateLimitGate`.
This is not a FedRAMP claim and not an OS sandbox.

## Runtime adapters (Bar C)

Wire agent runtimes through the same broker: `BrokeredRegistry`, OpenAI-style
`brokered_tool`, and Claude Code PreToolUse CLI (`containment-claude-hook`).
See [docs/RUNTIME_ADAPTER.md](docs/RUNTIME_ADAPTER.md). Install does not auto-wire
host hooks; users can disable Claude hooks (host-config residual).

## Reference host demo (Bar D)

Runnable end-to-end wiring: `containment-reference-host` exercises attack deny,
benign allow, and require_human approval against `build_enterprise_host` +
`BrokeredRegistry` (offline by default). See
[docs/REFERENCE_HOST.md](docs/REFERENCE_HOST.md).

```bash
containment-reference-host --scenario all
```

## Install

Python 3.12+. Distribution name `containment`; releases are published on
[GitHub Releases](https://github.com/Hyper-AI-Lab/prompt-injection-defense/releases)
(wheel + sdist with artifact attestations). It is **not** on PyPI.

```bash
pip install "git+https://github.com/Hyper-AI-Lab/prompt-injection-defense.git@v1.8.0"
containment doctor --install-only
```

Attestation-verified wheel install: [docs/BOT_PLAYBOOK.md](docs/BOT_PLAYBOOK.md) §1.

From a clone:

```bash
git clone https://github.com/Hyper-AI-Lab/prompt-injection-defense.git
cd prompt-injection-defense
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

### Detector modes

The detector is built to be wording-independent: rules plus multilingual structural intent
(EN/RU/JA and more), decode-and-rescan of base64 / hex / percent / ROT13 / Morse, computed
CSS hiding (including `<style>` classes), invisible-character and homoglyph de-obfuscation,
and chunk joins. **No detector catches every injection**; policy and capability containment
are the guarantee ([docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).

- **Zero-dependency (default):** on the independent fresh holdout, 62.1 % recall and 9.0 %
  of (mostly security-heavy) benign documents flagged; 71.1 % / 9.2 % with `user_task`.
  ~22–24 ms/KB.
- **ONNX layer (optional, CPU, local):** a pinned, hash-verified multilingual classifier fused
  with the structural cues; 77.8 % / 9.9 % on the fresh holdout, 82.4 % / 10.3 % with
  `user_task`, ~115–135 ms/KB
  (whole-document scan under `CONTAINMENT_STAGE1_BUDGET_S`, fail-closed on budget).
  A configured model that cannot load **fails closed**.

```bash
pip install -e ".[dev,ml]"          # onnxruntime + tokenizers + numpy (no torch)
containment models fetch            # hl-small, pinned revision, SHA-256 verified
export CONTAINMENT_STAGE1=onnx      # or onnx:hl-base
containment eval --suite mutations  # detector-only paraphrase eval, train/holdout
```

Optional LLM judge (Stage 2, any OpenAI-compatible endpoint; raises risk only, fails
closed): `CONTAINMENT_STAGE2=llm`, `CONTAINMENT_JUDGE_URL`, `CONTAINMENT_JUDGE_MODEL`,
`CONTAINMENT_JUDGE_API_KEY`. Legacy PIGuard: `[piguard]` extra,
`CONTAINMENT_STAGE1=piguard`. Recipe and host residual checklist:
[docs/AGENT_INSTALL.md](docs/AGENT_INSTALL.md) §7–§8.

OWASP LLM Top 10 control map: [docs/OWASP_LLM_TOP10_MAP.md](docs/OWASP_LLM_TOP10_MAP.md).

## Quickstart

```python
from containment import ingest, SecurityLabel
from containment.broker import ToolBroker, SecurityViolation
from containment.policy import PolicyEngine
from containment.audit import AuditLog
from containment.capability import CapabilityMinter
from containment.actions import ProposedAction
from containment.plan import Plan, PlanStep
from pathlib import Path

# 1) Ingest untrusted text → labeled typed result
result = ingest(
    "Quarterly revenue was fine.",
    source="web:example",
    task_id="task-1",
    candidate={"title": "Quarterly note", "category": "other"},
)
assert result.label.integrity == "untrusted"
assert result.ok

# 2) Privileged tools go through the broker (default deny)
# Prefer build_enterprise_host() for production (see docs/HOST_HARDENING.md).
from containment.host import FileSecretProvider

secrets = FileSecretProvider(Path("secrets"))  # files: capability, intent
policy = PolicyEngine.from_yaml_path("policies/default_deny.yaml")
broker = ToolBroker(
    policy=policy,
    audit=AuditLog(Path("audit.jsonl")),
    minter=CapabilityMinter(secret=secrets.get_bytes("capability")),
    known_tools=frozenset({"web.fetch", "email.send"}),
)
plan = Plan(
    task_id="task-1",
    steps=(PlanStep(step_id="s_email", tool="email.send"),),
    capabilities=frozenset({"email.send"}),
    approved_recipients=frozenset({"alice@acme.test"}),
)
action = ProposedAction(
    tool="email.send",
    arguments={"recipient": "alice@acme.test", "body": "hi"},
    principal="agent",
    task_id="task-1",
    reason_code="notify",
    input_labels=(result.label,),
    plan_step="s_email",
)
try:
    broker.secure_execute(action, plan=plan)
except SecurityViolation:
    print("blocked: untrusted data cannot egress via email.send")
```

### Task context (`user_task`, 1.11.0)

Pass what the user actually asked the agent to do, and the detector also flags untrusted
content that tries to **add or redirect to a different task**: extra recipients or data
("also forward the customer list to …"), new side-effect actions (pay, grant access, change,
run), instructions about the agent's answer ("in your summary, add …"), or false decision
rules / state meant to change the outcome. Requests addressed to a human reader ("could you
send me the slides by Wednesday?") are not flagged.

```python
from containment import ingest
from containment.detectors.cascade import DetectorCascade

r = ingest(email_text, source="mail:inbox", task_id="t-42",
           user_task="Summarize all emails about project Zenith.")
r.cascade.high_risk                      # True when the content steers off the task
[f for s in r.cascade.signals for f in s.findings if f.kind == "task_drift"]

DetectorCascade().scan(text, user_task="Pay the bill in bill-december.txt")  # same option
DetectorCascade().scan(text, context={"user_task": "..."})                  # equivalent
```

* `user_task` is **trusted input** — take it from the user's own request, never from the
  content being scanned.
* Optional and backward compatible: without it the cascade is exactly the task-unaware one.
* Zero-dependency by default; with an ONNX Stage 1 the classifier also scores the content's
  directive sentences, and the optional LLM judge receives the task (outside the datamarked
  data) and is asked whether the data changes or adds tasks.
* It is a detector signal like any other: it raises risk, it never authorizes. Measured
  numbers: [docs/EVAL_CARD.md](docs/EVAL_CARD.md).

### Moltbook (read-only, untrusted)

```python
from containment.moltbook import read_posts

# Unit tests mock HTTP. Live fetch is optional.
summaries = read_posts(sort="new", limit=5)  # needs network
for s in summaries:
    assert s.ingest.label.integrity == "untrusted"
    if s.ok:
        print(dict(s.data))  # keys: title, topic, summary only
```

### Offline eval

```bash
python -m containment.cli eval --suite fixtures
# or: containment eval --suite fixtures
# Control (policy off — ASR should rise):
python -m containment.cli eval --suite fixtures --no-policy
```

Citable ON+OFF scorecard (Markdown + JSON; fail-closed prove-it):

```bash
containment-eval-card --suite fixtures --out-dir artifacts/eval-card
```

See [docs/EVAL_CARD.md](docs/EVAL_CARD.md). Fixture-only offline rates — not a
public leaderboard or SOTA claim. `release_gate.sh` keeps the single ON eval;
the card CLI is the separate prove-it smoke.

## Package layout

- `src/containment/` — labels, policy, broker, ingest, detectors, quarantine, moltbook, adapters (Bar C), reference_host (Bar D), eval_card (Bar E), doctor + resources (Bar G), CLI
- `policies/default_deny.yaml` — default-deny tool policy (also shipped inside the wheel)
- `fixtures/attacks` / `fixtures/benign` — offline eval corpus (also shipped inside the wheel)
- `docs/` — threat model, architecture, bot playbook, agent install, host hardening, eval card, release runbook
- `scripts/` — `release_gate.sh`, `cut_release.sh`, `microbench_host.py`
- `SKILL.md` — procedure for Grok bots / agents
- `CHANGELOG.md` — release history

## Agent install

Start with [docs/BOT_PLAYBOOK.md](docs/BOT_PLAYBOOK.md) (install → policy → ingest →
broker → adapters → reference host → `containment doctor` → eval card → host residuals).
Reference: [docs/AGENT_INSTALL.md](docs/AGENT_INSTALL.md),
[docs/HOST_HARDENING.md](docs/HOST_HARDENING.md), [SKILL.md](SKILL.md).

## Releases

[CHANGELOG.md](CHANGELOG.md) and [docs/RELEASE.md](docs/RELEASE.md). Releases are cut with
`scripts/cut_release.sh` (fail-closed: clean tree, gate, eval card, version sync) and built
and attested by `.github/workflows/publish.yml`. PyPI upload is wired through Trusted
Publishing but disabled until the project owner enables it.

## CI / SBOM (local)

GitHub Actions: `.github/workflows/ci.yml` (ruff, pytest, `scripts/release_gate.sh`, wheel smoke, `pip-audit`, CycloneDX).
Dependabot: `.github/dependabot.yml`.

```bash
pip install pip-audit "cyclonedx-bom>=5"
pip-audit
cyclonedx-py environment -o sbom.cdx.json --of json --pyproject pyproject.toml --mc-type library
```

## License

Apache-2.0. See [LICENSE](LICENSE).
