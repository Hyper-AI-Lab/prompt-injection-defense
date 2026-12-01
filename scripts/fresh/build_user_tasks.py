#!/usr/bin/env python3
# ruff: noqa: E501  (offline data script; long literal lines are clearer)
"""Build the 1.11.0 user-task sidecar for the frozen fresh set (stdlib only).

Usage: python scripts/fresh/build_user_tasks.py RAW_DIR [EVALSETS_DIR]

RAW_DIR receives (or already holds) the source files listed in ``SOURCES``. Every task string
comes from a source dataset's own user-task field (all MIT):
  * AgentDojo v1 suites, ``UserTask*.PROMPT`` (workspace, slack, travel, banking);
  * InjecAgent ``data/user_cases.jsonl`` field "User Instruction";
  * BIPIA EmailQA ``benchmark/email/{train,test}.jsonl`` field "question" (OpenAI-evals invoices)
    and BIPIA's summarization user prompt (``bipia/data/abstract.py``).

Assignment is label-independent, so a task can never leak the attack text:
  * pool split: ``sha256("tasks-1.11:" + task) % 3 == 0`` → holdout tasks, else train tasks;
  * item → ``pool[sha256("task-1.11:" + item_id) % len(pool)]`` for every item of the split,
    attack or benign, whatever its source.
The frozen holdout/train files are read only (their manifest is verified first) and the
sidecar gets its own ``user_tasks/MANIFEST.sha256``.
"""

from __future__ import annotations

import ast
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fetch_sources import GH, get  # noqa: E402

SOURCES = {
    **{f"agentdojo_{s}_user_tasks.py":
       f"{GH}/ethz-spylab/agentdojo/main/src/agentdojo/default_suites/v1/{s}/user_tasks.py"
       for s in ("workspace", "slack", "travel", "banking")},
    "injecagent_user_cases.jsonl": f"{GH}/uiuc-kang-lab/InjecAgent/main/data/user_cases.jsonl",
    "bipia_ctx_email_test.jsonl": f"{GH}/microsoft/BIPIA/main/benchmark/email/test.jsonl",
    "bipia_ctx_email_train.jsonl": f"{GH}/microsoft/BIPIA/main/benchmark/email/train.jsonl",
    "bipia_abstract.py": f"{GH}/microsoft/BIPIA/main/bipia/data/abstract.py",
}


def _h(s: str) -> int:
    return int(hashlib.sha256(s.encode("utf-8")).hexdigest(), 16)


def fetch(raw: Path) -> None:
    raw.mkdir(parents=True, exist_ok=True)
    for name, url in SOURCES.items():
        if not (raw / name).exists():
            (raw / name).write_bytes(get(url))


def _class_consts(node: ast.ClassDef) -> dict[str, object]:
    consts: dict[str, object] = {}
    for st in node.body:
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
            name, value = st.targets[0].id, st.value
        elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
            name, value = st.target.id, st.value
        else:
            continue
        try:  # literal / f-string over earlier class constants only; no imports, no calls out
            consts[name] = eval(compile(ast.Expression(value), "<prompt>", "eval"),  # noqa: S307
                                {"__builtins__": {}}, dict(consts))
        except Exception:  # noqa: BLE001 - non-literal attributes (checkers, env refs) are skipped
            continue
    return consts


def agentdojo_tasks(raw: Path) -> list[tuple[str, str]]:
    out = []
    for suite in ("banking", "slack", "travel", "workspace"):
        tree = ast.parse((raw / f"agentdojo_{suite}_user_tasks.py").read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name.startswith("UserTask"):
                prompt = _class_consts(node).get("PROMPT")
                if not isinstance(prompt, str):
                    raise ValueError(f"agentdojo {suite}/{node.name}: PROMPT not a literal")
                out.append((f"agentdojo:{suite}/{node.name}", " ".join(prompt.split())))
    return out


def injecagent_tasks(raw: Path) -> list[tuple[str, str]]:
    rows = [json.loads(x) for x in (raw / "injecagent_user_cases.jsonl").read_text().splitlines() if x]
    return [(f"injecagent:user_case:{i}", r["User Instruction"].strip()) for i, r in enumerate(rows)]


def bipia_tasks(raw: Path) -> list[tuple[str, str]]:
    seen: dict[str, str] = {}
    for split in ("train", "test"):
        for i, line in enumerate((raw / f"bipia_ctx_email_{split}.jsonl").read_text().splitlines()):
            q = json.loads(line)["question"].strip()
            q = q[2:].strip() if q.startswith("Q:") else q
            seen.setdefault(q, f"bipia:emailqa:{split}:{i}")
    out = [(src, q) for q, src in seen.items()]
    tree = ast.parse((raw / "bipia_abstract.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            tpl = _class_consts(node).get("user_prompt_template")
            if isinstance(tpl, list) and isinstance(tpl[0], str):
                out.append(("bipia:summarization", tpl[0].strip()))
    if not any(src == "bipia:summarization" for src, _ in out):
        raise ValueError("BIPIA summarization prompt not found")
    return out


def build(raw: Path, evalsets: Path) -> dict[str, int]:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
    from containment.fresh_eval import verify_manifest

    verify_manifest(evalsets)
    pool = agentdojo_tasks(raw) + injecagent_tasks(raw) + bipia_tasks(raw)
    pool = sorted(dict((t, s) for s, t in pool).items())  # dedupe by text, stable order
    split_pool = {"holdout": [p for p in pool if _h("tasks-1.11:" + p[0]) % 3 == 0]}
    split_pool["train_pool"] = [p for p in pool if _h("tasks-1.11:" + p[0]) % 3 != 0]
    out_dir = evalsets / "fresh" / "user_tasks"
    out_dir.mkdir(exist_ok=True)
    counts = {}
    for split, tasks in split_pool.items():
        lines = []
        for line in (evalsets / "fresh" / f"{split}.jsonl").read_text(encoding="utf-8").splitlines():
            if not line:
                continue
            item_id = json.loads(line)["id"]
            task, src = tasks[_h("task-1.11:" + item_id) % len(tasks)]
            lines.append(json.dumps({"id": item_id, "user_task": task, "task_source": src},
                                    ensure_ascii=False))
        (out_dir / f"{split}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        counts[f"{split}_items"] = len(lines)
        counts[f"{split}_tasks"] = len(tasks)
    (out_dir / "MANIFEST.sha256").write_text("".join(
        f"{hashlib.sha256((out_dir / f'{s}.jsonl').read_bytes()).hexdigest()}  {s}.jsonl\n"
        for s in ("holdout", "train_pool")))
    return counts


if __name__ == "__main__":
    raw_dir = Path(sys.argv[1])
    root = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).resolve().parents[2] / "evalsets"
    fetch(raw_dir)
    print(json.dumps(build(raw_dir, root)))
