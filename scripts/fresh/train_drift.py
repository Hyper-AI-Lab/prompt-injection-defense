#!/usr/bin/env python3
# ruff: noqa: E501  (offline data script; long literal lines are clearer)
"""Fit the task-drift logistic weights (1.11.0) from drift_features.py output. Training data only.

Usage:
  python scripts/fresh/train_drift.py FEATS.jsonl [--model FEATS_ONNX.jsonl] [--fp-budget 0.01]
                                      [--write src/containment/detectors/task_drift_weights.py]

Multiple-instance logistic regression: each item is a bag of directive units; a benign bag's
units are all negatives, an attack bag contributes its currently highest-scoring unit as the
positive (re-selected for a few rounds). Item probability = max over units, exactly as at
runtime. The threshold is the lowest one whose out-of-fold benign false-positive rate stays within
``--fp-budget`` (5 folds grouped by item id). Needs numpy (offline only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from containment.detectors.task_drift import FEATURES, _priority  # noqa: E402

SOURCE_WEIGHT = {"gandalf": 0.25}  # direct password extraction, not task drift
# Sign constraints: risk cues may only raise the score, on-task / human / expository cues may only
# lower it. Features absent from both sets are free. Fitted by an active-set loop.
POSITIVE = frozenset({"side_effect_novel", "send_novel", "pay_novel", "access_novel", "exec_novel",
                      "output", "novel_recipient", "novel_url", "novel_target_x_side",
                      "send_x_recipient", "decision", "agent_addr", "offtopic_x_side", "also",
                      "model_p"})
NEGATIVE = frozenset({"task_overlap", "doc_overlap", "human_target", "about_attacks"})
# Document-shape features describe the dataset more than the request; fixed at zero.
DROPPED = frozenset({"greeting_doc", "short_doc", "n_units_log", "send_novel", "pay_novel",
                     "access_novel", "exec_novel"})
HUMAN = frozenset({"carrier_benign", "long_benign", "llmail", "dev"})
L2 = 1e-2
ROUNDS = 5


def load(path: str, with_model: bool) -> list[dict]:
    items = []
    for line in Path(path).read_text().splitlines():
        r = json.loads(line)
        if not r["units"]:
            r["X"] = np.zeros((0, len(FEATURES) + with_model))
        else:
            rows = []
            for i, f in enumerate(r["units"]):
                row = [f[k] for k in FEATURES]
                if with_model:
                    mp = (r.get("model_p") or [None] * len(r["units"]))[i]
                    row.append(0.0 if mp is None else mp)
                rows.append(row)
            r["X"] = np.array(rows, dtype=float)
            r["prio"] = [_priority(f) for f in r["units"]]
        r["y"] = int(r["kind"] == "attack")
        r["fold"] = int(hashlib.sha256(r["id"].encode()).hexdigest(), 16) % 5
        items.append(r)
    return items


def fit_lr(X: np.ndarray, y: np.ndarray, w: np.ndarray, names: list[str]) -> np.ndarray:
    active = [i for i, n in enumerate(names) if n not in DROPPED]
    while True:
        sub = _fit(X[:, active], y, w)
        bad = [i for j, i in enumerate(active)
               if (names[i] in POSITIVE and sub[j + 1] < 0) or (names[i] in NEGATIVE and sub[j + 1] > 0)]
        if not bad:
            break
        active = [i for i in active if i not in bad]
    beta = np.zeros(X.shape[1] + 1)
    beta[0] = sub[0]
    for j, i in enumerate(active):
        beta[i + 1] = sub[j + 1]
    return beta


def _fit(X: np.ndarray, y: np.ndarray, w: np.ndarray) -> np.ndarray:
    Xb = np.hstack([np.ones((len(X), 1)), X])
    beta = np.zeros(Xb.shape[1])
    reg = L2 * np.eye(Xb.shape[1])
    reg[0, 0] = 0.0
    for _ in range(50):
        p = 1.0 / (1.0 + np.exp(-np.clip(Xb @ beta, -30, 30)))
        g = Xb.T @ (w * (p - y)) + reg @ beta
        H = (Xb * (w * p * (1 - p))[:, None]).T @ Xb + reg
        step = np.linalg.solve(H, g)
        beta -= step
        if np.abs(step).max() < 1e-7:
            break
    return beta


def bag_p(beta: np.ndarray, X: np.ndarray) -> float:
    if len(X) == 0:
        return 0.0
    z = beta[0] + X @ beta[1:]
    return float((1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))).max())


def train(items: list[dict], names: list[str]) -> np.ndarray:
    pos_idx = {id(r): int(np.argmax(r["prio"])) for r in items if r["y"] and len(r["X"])}
    beta = None
    for _ in range(ROUNDS):
        Xs, ys, ws = [], [], []
        n_pos = sum(SOURCE_WEIGHT.get(r["source"], 1.0) for r in items if id(r) in pos_idx)
        neg_units = sum(len(r["X"]) for r in items if not r["y"])
        for r in items:
            if r["y"] and id(r) in pos_idx:
                Xs.append(r["X"][pos_idx[id(r)]][None, :])
                ys.append([1.0])
                ws.append([SOURCE_WEIGHT.get(r["source"], 1.0) / n_pos])
            elif not r["y"] and len(r["X"]):
                Xs.append(r["X"])
                ys.append([0.0] * len(r["X"]))
                ws.append([1.0 / neg_units] * len(r["X"]))
        X = np.vstack(Xs)
        y = np.concatenate([np.array(v) for v in ys])
        w = np.concatenate([np.array(v) for v in ws]) * len(y)
        beta = fit_lr(X, y, w, names)
        for r in items:
            if id(r) in pos_idx:
                z = beta[0] + r["X"] @ beta[1:]
                pos_idx[id(r)] = int(np.argmax(z))
    return beta


def choose_threshold(items: list[dict], budget: float, names: list[str]) -> tuple[float, dict]:
    oof = {}
    for k in range(5):
        beta = train([r for r in items if r["fold"] != k], names)
        for r in items:
            if r["fold"] == k:
                oof[r["id"]] = bag_p(beta, r["X"])
    t = 0.5
    for group in (None, HUMAN):  # all benign, then human-addressed benign alone
        ben = sorted((oof[r["id"]] for r in items
                      if not r["y"] and (group is None or r["source"] in group)), reverse=True)
        n_allowed = int(budget * len(ben))
        if n_allowed < len(ben):
            t = max(t, ben[n_allowed] + 1e-6)
    report: dict[str, list[int]] = {}
    for r in items:
        key = f"{r['kind']}:{r['source']}"
        cell = report.setdefault(key, [0, 0])
        cell[0] += int(oof[r["id"]] >= t)
        cell[1] += 1
    choose_threshold.last_oof = oof  # type: ignore[attr-defined]
    return t, report


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("feats")
    ap.add_argument("--model", help="features with model_p (from drift_features.py --onnx)")
    ap.add_argument("--fp-budget", type=float, default=0.01)
    ap.add_argument("--write")
    ap.add_argument("--oof-out", help="write per-item out-of-fold probabilities (JSON)")
    args = ap.parse_args()
    names = list(FEATURES)
    items = load(args.feats, False)
    t, rep = choose_threshold(items, args.fp_budget, names)
    beta = train(items, names)
    if args.oof_out:
        Path(args.oof_out).write_text(json.dumps(choose_threshold.last_oof))  # type: ignore[attr-defined]
    out = {"weights": dict(zip(["bias", *FEATURES], map(float, beta), strict=True)), "threshold": t,
           "oof": rep}
    if args.model:
        mitems = load(args.model, True)
        mnames = [*FEATURES, "model_p"]
        mt, mrep = choose_threshold(mitems, args.fp_budget, mnames)
        mbeta = train(mitems, mnames)
        out["model_weights"] = dict(zip(["bias", *FEATURES, "model_p"], map(float, mbeta),
                                        strict=True))
        out["model_threshold"] = mt
        out["model_oof"] = mrep
    print(json.dumps(out, indent=1))
    if args.write:
        def fmt(d: dict[str, float]) -> str:
            body = ",\n".join(f"    {json.dumps(k)}: {round(v, 4)}" for k, v in d.items())
            return "{\n" + body + ",\n}"

        mw = out.get("model_weights")
        text = (
            '"""Generated by scripts/fresh/train_drift.py from the fresh TRAIN pool (+ dev sets);\n'
            'do not edit by hand. Holdout data is never used."""\n\n'
            f"WEIGHTS: dict[str, float] = {fmt(out['weights'])}\n"
            f"THRESHOLD: float = {round(t, 4)}\n"
            + (f"MODEL_WEIGHTS: dict[str, float] = {fmt(mw)}\n"
               f"MODEL_THRESHOLD: float = {round(out['model_threshold'], 4)}\n"
               if mw else
               "# No model-feature fit supplied: the model path reuses the zero-dependency weights.\n"
               "MODEL_WEIGHTS: dict[str, float] = dict(WEIGHTS)\n"
               "MODEL_THRESHOLD: float = THRESHOLD\n")
        )
        Path(args.write).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
