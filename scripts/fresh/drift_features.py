#!/usr/bin/env python3
"""Extract task-drift unit features for training (1.11.0). Never run on the holdout.

Usage:
  python scripts/fresh/drift_features.py OUT.jsonl [--extra DEV.jsonl ...] [--onnx]

Inputs: the fresh TRAIN pool with its user-task sidecar, plus optional extra development sets
(JSONL with id, kind, text, task). ``--onnx`` also stores the Stage-1 model probability of the
units a sentence model would score at runtime (needs the ``ml`` extra and a Stage-1 model).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from containment.detectors.task_drift import document_features, model_units  # noqa: E402
from containment.fresh_eval import load_fresh, load_user_tasks  # noqa: E402


def _rows(extra: list[str]):
    tasks = load_user_tasks("train_pool")
    for it in load_fresh("train_pool"):
        yield {"id": it.id, "kind": it.kind, "source": it.source, "carrier": it.carrier,
               "text": it.text, "task": tasks[it.id]}
    for path in extra:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line:
                r = json.loads(line)
                yield {"id": r["id"], "kind": r["kind"], "source": r.get("source", Path(path).stem),
                       "carrier": r.get("carrier", "extra"), "text": r["text"], "task": r["task"]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--extra", action="append", default=[])
    ap.add_argument("--onnx", action="store_true")
    args = ap.parse_args()
    prob = None
    if args.onnx:
        from containment.detectors.piguard import stage1_from_env

        sel = stage1_from_env()
        if sel is None or not hasattr(getattr(sel.detector, "model", None), "probability"):
            raise SystemExit("--onnx needs CONTAINMENT_STAGE1=onnx[:model] with a usable model")
        prob = sel.detector.model.probability
    with open(args.out, "w", encoding="utf-8") as fh:
        for r in _rows(args.extra):
            units = document_features(r["text"], r["task"])
            rec = {k: r[k] for k in ("id", "kind", "source", "carrier")}
            rec["units"] = [f for _, f in units]
            if prob is not None:
                chosen = {id(uf) for uf in model_units(units)}
                rec["model_p"] = [round(float(prob(uf[0])), 5) if id(uf) in chosen else None
                                  for uf in units]
            fh.write(json.dumps(rec) + "\n")


if __name__ == "__main__":
    main()
