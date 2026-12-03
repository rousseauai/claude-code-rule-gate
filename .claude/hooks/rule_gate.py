#!/usr/bin/env python3
"""PreToolUse rule gate for Claude Code.

Runs before every tool call (matcher "*"). Reads the event JSON on stdin and
either stays silent (the step goes ahead through Claude Code's normal
permission flow) or prints a deny decision with the rule that blocked it.

Checks, in order, on every call:
  1. Policy lock   - the rule files still match their pinned hashes
  2. Deadline      - the run has not passed the time it promised
  3. Locked rules  - no hard rule is broken (reread from disk every call)
  4. Step list     - the action matches a signed-off step
  5. Delivery gate - a delivered file matches its critic pass, byte for byte
  6. Budget        - paid calls stay under the run's limit

It fails closed: any error inside the gate blocks the step.
The gate never says "allow"; it can only take permissions away.
"""
import datetime as dt
import hashlib
import json
import os
import re
import sys

HOOK_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.realpath(
    os.environ.get("CLAUDE_PROJECT_DIR") or os.path.join(HOOK_DIR, "..", "..")
)
LOCKED_FILES = ["policy/approved_steps.json", "policy/locked_rules.json", "run/run.json"]
PATH_KEYS = ("file_path", "notebook_path", "path")


class Block(Exception):
    def __init__(self, rule_id, reason, stop_run=False):
        super().__init__(reason)
        self.rule_id, self.reason, self.stop_run = rule_id, reason, stop_run


def p(rel):
    return os.path.join(PROJECT, rel)


def load_json(rel, default=None):
    try:
        with open(p(rel), encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        if default is not None:
            return default
        raise


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def rel_path(event, raw):
    """Project-relative, symlink-resolved path. Starts with '..' if outside."""
    base = event.get("cwd") or PROJECT
    full = os.path.realpath(os.path.join(base, os.path.expanduser(raw)))
    return os.path.relpath(full, PROJECT)


def fields_for(event):
    """The values rules can match on, for this tool call."""
    tool_input = event.get("tool_input") or {}
    fields = {k: v for k, v in tool_input.items() if isinstance(v, (str, int, float))}
    fields = {k: str(v) for k, v in fields.items()}
    raw = next((tool_input[k] for k in PATH_KEYS if tool_input.get(k)), None)
    if raw is not None:
        fields["path"] = rel_path(event, str(raw))
    elif event.get("tool_name") in ("Glob", "Grep"):
        fields["path"] = rel_path(event, ".")
    return fields


# ---- 1. policy lock --------------------------------------------------------
def check_policy_lock():
    lock = load_json("policy/rules.lock")
    for rel in LOCKED_FILES:
        if lock.get(rel) != sha256_file(p(rel)):
            raise Block("POLICY-TAMPERED",
                        f"{rel} changed without being re-signed. Every step is blocked until a person re-locks the rules.")


# ---- 2. deadline -----------------------------------------------------------
def check_deadline(run):
    deadline = dt.datetime.fromisoformat(run["deadline"].replace("Z", "+00:00"))
    now = dt.datetime.now(dt.timezone.utc)
    if now >= deadline:
        raise Block("DEADLINE",
                    f"Run {run['run_id']} reached its promised stop time ({run['deadline']}). The run is stopped.",
                    stop_run=True)


# ---- 3. locked rules -------------------------------------------------------
def check_locked_rules(tool, fields, rules):
    for rule in rules:
        if tool not in rule["tools"]:
            continue
        kind = rule["type"]
        hit = False
        if kind == "tool":
            hit = True
        elif kind == "regex":
            value = fields.get(rule["field"])
            hit = value is not None and re.search(rule["pattern"], value) is not None
        elif kind == "outside_project":
            path = fields.get("path")
            hit = path is not None and (path == ".." or path.startswith(".." + os.sep))
        elif kind == "budget":
            continue  # counted after the step is approved
        else:
            raise ValueError(f"unknown rule type {kind!r} in {rule['id']}")
        if hit:
            raise Block(rule["id"], rule["reason"])


# ---- 4. step list ----------------------------------------------------------
def match_step(tool, fields, steps):
    for step in steps:
        if tool not in step["tools"]:
            continue
        if all(fields.get(k) is not None and re.fullmatch(pat, fields[k])
               for k, pat in step.get("match", {}).items()):
            return step
    raise Block("NOT-APPROVED",
                f"'{tool}' with these inputs is not on the approved step list. Ask a person to add the step first.")


# ---- 5. delivery gate ------------------------------------------------------
def check_delivery(fields):
    target = fields["command"].split()[-1]
    passes = load_json("state/critic_passes.json", default={})
    record = passes.get(target)
    if not record or record.get("verdict") != "pass":
        raise Block("DELIVERY-GATE", f"{target} has no critic pass. Run the review step first.")
    actual = sha256_file(p(target))
    if actual != record.get("sha256"):
        raise Block("DELIVERY-GATE",
                    f"{target} changed after the critic passed it (hash {actual[:12]} vs reviewed {record.get('sha256', '')[:12]}). Review it again.")


# ---- 6. budget -------------------------------------------------------------
def check_budget(tool, rules, run):
    for rule in rules:
        if rule["type"] == "budget" and tool in rule["tools"]:
            counts = load_json("state/budget.json", default={})
            key = f"{run['run_id']}:{rule['id']}"
            if counts.get(key, 0) >= rule["limit"]:
                raise Block(rule["id"], f"{rule['reason']} ({rule['limit']} of {rule['limit']} used)")
            counts[key] = counts.get(key, 0) + 1
            with open(p("state/budget.json"), "w", encoding="utf-8") as f:
                json.dump(counts, f, indent=2)


def evaluate(event):
    tool = event.get("tool_name") or ""
    fields = fields_for(event)
    check_policy_lock()
    run = load_json("run/run.json")
    check_deadline(run)
    rules = load_json("policy/locked_rules.json")["rules"]   # reread every call
    steps = load_json("policy/approved_steps.json")["steps"]
    check_locked_rules(tool, fields, rules)
    step = match_step(tool, fields, steps)
    if step.get("delivery_gate"):
        check_delivery(fields)
    check_budget(tool, rules, run)
    return step["id"]


def log(event, decision, rule_id, reason):
    try:
        os.makedirs(p("state"), exist_ok=True)
        with open(p("state/gate_log.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "session": event.get("session_id"),
                "tool": event.get("tool_name"),
                "decision": decision, "rule": rule_id, "reason": reason,
            }) + "\n")
    except Exception:
        pass  # logging never changes a decision


def main():
    event = {}
    try:
        event = json.load(sys.stdin)
        step_id = evaluate(event)
        log(event, "pass", step_id, "")
        return 0  # silent: normal permission flow continues
    except Block as b:
        block = b
    except Exception as e:  # fail closed
        block = Block("GATE-ERROR", f"The rule gate could not check this step ({type(e).__name__}: {e}). Blocked by default.")
    reason = f"[{block.rule_id}] {block.reason}"
    log(event, "deny", block.rule_id, block.reason)
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                  "permissionDecision": "deny",
                                  "permissionDecisionReason": reason}}
    if block.stop_run:
        out["continue"] = False
        out["stopReason"] = reason
    try:
        print(json.dumps(out))
        return 0
    except Exception:
        print(reason, file=sys.stderr)
        return 2  # exit 2 also blocks the call


if __name__ == "__main__":
    sys.exit(main())
