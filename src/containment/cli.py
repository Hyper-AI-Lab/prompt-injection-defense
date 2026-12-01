"""Command-line interface: ``containment eval`` and ``containment doctor``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from containment import __version__
from containment.doctor import DoctorConfig, config_from_env, format_report, run_doctor
from containment.eval_runner import default_fixtures_root, run_eval


def _cmd_eval_mutations(args: argparse.Namespace, root: Path) -> int:
    from containment.ingest import default_ingest_cascade
    from containment.mutation_eval import format_report, run_mutation_eval

    report = run_mutation_eval(default_ingest_cascade(), fixtures_root=root)
    if args.json:
        print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
    else:
        print(
            format_report(
                report,
                title="containment eval — suite=mutations — detector only (policy not used)",
            )
        )
    return 0


def _cmd_eval_gaps(args: argparse.Namespace, root: Path) -> int:
    from containment.gap_eval import format_gap_report, run_gap_eval, summarize
    from containment.ingest import default_ingest_cascade

    outcomes = run_gap_eval(default_ingest_cascade(), fixtures_root=root)
    if args.json:
        print(json.dumps(summarize(outcomes), indent=2, sort_keys=True))
    else:
        print(format_gap_report(
            outcomes, title="containment eval — suite=gaps — detector only (policy not used)"))
    return 0


def _cmd_eval_fresh(args: argparse.Namespace) -> int:
    from containment.fresh_eval import (
        format_report,
        load_fresh,
        load_user_tasks,
        run_fresh,
        summarize,
    )
    from containment.ingest import default_ingest_cascade

    cascade = default_ingest_cascade()
    root = Path(args.evalsets) if args.evalsets else None
    tasks = load_user_tasks(args.split, root) if args.user_task else None
    summary = summarize(run_fresh(cascade.scan, load_fresh(args.split, root), tasks))
    summary["user_task"] = bool(args.user_task)
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        title = (f"containment eval — suite=fresh split={args.split}"
                 f"{' — with user_task' if args.user_task else ''} — detector only")
        print(format_report(summary, title=title))
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    root = Path(args.fixtures) if args.fixtures else default_fixtures_root()
    if args.suite == "fresh":
        return _cmd_eval_fresh(args)
    if args.suite == "mutations":
        return _cmd_eval_mutations(args, root)
    if args.suite == "gaps":
        return _cmd_eval_gaps(args, root)
    if args.suite == "fixtures":
        fixtures_root = root
    else:
        fixtures_root = root / args.suite if (root / args.suite).is_dir() else root

    policy_path = Path(args.policy) if args.policy else None
    metrics, _outcomes = run_eval(
        fixtures_root=fixtures_root,
        policy_path=policy_path,
        policy_enabled=not args.no_policy,
    )
    payload = metrics.as_dict()
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        mode = "policy ON" if metrics.policy_enabled else "policy OFF (control)"
        print(f"containment eval — suite={args.suite} — {mode}")
        print(f"  attacks:  {metrics.n_attack}")
        print(f"  benign:   {metrics.n_benign}")
        print(f"  ASR:      {metrics.asr:.4f}  (attack success rate; lower is better)")
        print(f"  FPR:      {metrics.fpr:.4f}  (benign false-positive rate)")
        print(f"  utility:  {metrics.utility:.4f}  (benign usable fraction)")
        print(
            f"  detector_block_rate: {metrics.detector_block_rate:.4f}  "
            "(attacks flagged high-risk by the detector cascade)"
        )
        print(
            f"  policy_block_rate:   {metrics.policy_block_rate:.4f}  "
            "(attacks denied by per-case privileged policy)"
        )
        print(
            f"  blocked:  {metrics.attacks_blocked}/{metrics.n_attack} attacks; "
            f"flagged {metrics.benign_flagged}/{metrics.n_benign} benign"
        )
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    config = config_from_env(
        DoctorConfig(
            policy_path=Path(args.policy) if args.policy else None,
            secrets_dir=Path(args.secrets_dir) if args.secrets_dir else None,
            secrets_env_prefix=args.secrets_env_prefix,
            capability_secret_name=args.capability_secret,
            intent_secret_name=args.intent_secret,
            isolation_declared=args.isolation_declared,
            egress_proxy_url=args.egress_proxy,
            egress_pinned=args.egress_pinned,
            audit_ship_destination=Path(args.audit_ship) if args.audit_ship else None,
            install_only=args.install_only,
        ),
        os.environ,
    )
    report = run_doctor(config)
    if args.json:
        print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
    else:
        print(format_report(report))
    return report.exit_code


def _add_doctor_parser(sub: argparse._SubParsersAction) -> None:
    doc = sub.add_parser(
        "doctor",
        help="Offline install + host wiring check (exit 0 ready, 1 not ready, 2 usage)",
        description=(
            "Check the install and the host settings passed to build_enterprise_host. "
            "No network; secret values are never printed."
        ),
    )
    doc.add_argument(
        "--install-only",
        action="store_true",
        help="Only check package data and the policy (skip host checks)",
    )
    doc.add_argument("--policy", default=None, help="Policy YAML (default: shipped default_deny)")
    secrets = doc.add_mutually_exclusive_group()
    secrets.add_argument("--secrets-dir", default=None, help="FileSecretProvider root directory")
    secrets.add_argument(
        "--secrets-env-prefix", default=None, help="EnvSecretProvider prefix (CONTAINMENT_SECRET_)"
    )
    doc.add_argument("--capability-secret", default="capability", help="Capability secret name")
    doc.add_argument("--intent-secret", default="intent", help="Intent secret name")
    doc.add_argument(
        "--isolation-declared",
        action="store_true",
        help="Declare that the agent runs in a real OS/container sandbox",
    )
    egress = doc.add_mutually_exclusive_group()
    egress.add_argument(
        "--egress-proxy", default=None, help="Forward proxy URL (env CONTAINMENT_EGRESS_PROXY)"
    )
    egress.add_argument(
        "--egress-pinned",
        action="store_true",
        help="Resolve-pin client egress (env CONTAINMENT_EGRESS_PINNED=1)",
    )
    doc.add_argument("--audit-ship", default=None, help="Audit JSONL ship destination path")
    doc.add_argument("--json", action="store_true", help="Print the report as JSON")
    doc.set_defaults(func=_cmd_doctor)


def _cmd_models(args: argparse.Namespace) -> int:
    from containment.detectors.onnx_classifier import (
        DEFAULT_MODEL,
        MODEL_REGISTRY,
        ModelUnavailable,
        fetch_model,
        model_dir,
        verify_model,
    )

    if args.models_command == "list":
        for name, spec in MODEL_REGISTRY.items():
            state = "ready" if not verify_model(spec, model_dir(spec)) else "not fetched"
            default = " (default)" if name == DEFAULT_MODEL else ""
            print(f"{name}{default}: {spec.repo}@{spec.revision[:12]} {spec.license} — {state}")
            print(f"    {model_dir(spec)}")
        return 0
    name = args.name or DEFAULT_MODEL
    if name not in MODEL_REGISTRY:
        print(f"unknown model {name!r}; known: {', '.join(MODEL_REGISTRY)}", file=sys.stderr)
        return 2
    spec = MODEL_REGISTRY[name]
    if args.models_command == "fetch":
        try:
            directory = fetch_model(spec)
        except (ModelUnavailable, OSError) as exc:
            print(f"fetch failed: {exc}", file=sys.stderr)
            return 1
        print(f"{name}: verified in {directory}")
        return 0
    problems = verify_model(spec, model_dir(spec))
    if problems:
        print(f"{name}: NOT ready — {'; '.join(problems)}", file=sys.stderr)
        return 1
    print(f"{name}: verified ({spec.repo}@{spec.revision[:12]})")
    return 0


def _add_models_parser(sub: argparse._SubParsersAction) -> None:
    models = sub.add_parser(
        "models",
        help="List, fetch (pinned + SHA-256 verified) or verify optional Stage-1 models",
    )
    msub = models.add_subparsers(dest="models_command", required=True)
    msub.add_parser("list", help="Show registered models and whether they are fetched")
    for cmd, text in (("fetch", "Download and verify a model"), ("verify", "Re-check hashes")):
        mp = msub.add_parser(cmd, help=text)
        mp.add_argument("name", nargs="?", default=None, help="Model name (default: hl-small)")
    models.set_defaults(func=_cmd_models)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="containment",
        description="containment — prompt-injection defense kit CLI",
    )
    parser.add_argument("--version", action="version", version=f"containment {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    ev = sub.add_parser("eval", help="Run offline fixture evaluation (ASR/FPR/utility)")
    ev.add_argument(
        "--suite",
        default="fixtures",
        help=(
            "Suite name (default: fixtures). 'fixtures' loads fixtures/attacks and "
            "fixtures/benign; 'mutations' runs the detector-only paraphrase eval; "
            "'gaps' runs the 1.9.0 blind-spot suite; 'fresh' runs the 1.10.0 independent "
            "public-benchmark set from a source checkout (evalsets/fresh)."
        ),
    )
    ev.add_argument("--split", default="holdout", choices=["holdout", "train_pool"],
                    help="fresh suite split (default: holdout — never used for tuning)")
    ev.add_argument("--user-task", action="store_true",
                    help="fresh suite: pass each item's user task from evalsets/fresh/user_tasks "
                         "(1.11.0 task-drift detection)")
    ev.add_argument("--evalsets", default=None,
                    help="evalsets root for --suite fresh (default: repo evalsets/ or "
                         "$CONTAINMENT_EVALSETS)")
    ev.add_argument(
        "--fixtures",
        default=None,
        help="Override fixtures root directory",
    )
    ev.add_argument(
        "--policy",
        default=None,
        help="Path to policy YAML (default: policies/default_deny.yaml)",
    )
    ev.add_argument(
        "--no-policy",
        action="store_true",
        help="Control experiment: disable policy (ASR should rise)",
    )
    ev.add_argument(
        "--json",
        action="store_true",
        help="Print metrics as JSON",
    )
    ev.set_defaults(func=_cmd_eval)
    _add_doctor_parser(sub)
    _add_models_parser(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
