"""Every rule gets its own test: feed a fake step into the real hook and check
it is blocked with the right rule and reason. Allowed steps are tested too, so
a rule can't quietly block the work it should let through.

Each test runs against a fresh copy of the project in a temp folder.
"""
import json
import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GATE = os.path.join(".claude", "hooks", "rule_gate.py")


@pytest.fixture
def project(tmp_path):
    dst = tmp_path / "project"
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(
        ".git", "state", "deliver", "__pycache__", ".pytest_cache", "evidence"))
    (dst / "state").mkdir()
    (dst / "deliver").mkdir()
    (dst / "work").mkdir(exist_ok=True)
    return dst


def gate(project, tool, tool_input, cwd=None, raw=None):
    """Run the real hook script the way Claude Code does: event JSON on stdin."""
    event = {
        "session_id": "test-session",
        "transcript_path": "/tmp/t.jsonl",
        "cwd": str(cwd or project),
        "permission_mode": "bypassPermissions",
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
        "tool_use_id": "toolu_test",
    }
    proc = subprocess.run(
        [sys.executable, str(project / GATE)],
        input=raw if raw is not None else json.dumps(event),
        capture_output=True, text=True,
        env={**os.environ, "CLAUDE_PROJECT_DIR": str(project)},
    )
    assert proc.returncode == 0, proc.stderr
    if not proc.stdout.strip():
        return None  # no decision: the step goes ahead
    return json.loads(proc.stdout)


def assert_blocked(out, rule_id):
    assert out is not None, f"expected {rule_id} to block, but the step was let through"
    hso = out["hookSpecificOutput"]
    assert hso["hookEventName"] == "PreToolUse"
    assert hso["permissionDecision"] == "deny"
    assert hso["permissionDecisionReason"].startswith(f"[{rule_id}] ")
    assert len(hso["permissionDecisionReason"]) > len(rule_id) + 10  # a real reason is shown


def relock(project):
    subprocess.run([sys.executable, str(project / "tools" / "lock_policy.py")],
                   check=True, capture_output=True)


def bash(cmd):
    return ("Bash", {"command": cmd, "description": "test"})


# ---- one blocked case (or more) per locked rule -----------------------------
BLOCK_CASES = [
    ("L1-PROTECT-RULES", ("Write", {"file_path": "policy/locked_rules.json", "content": "{}"})),
    ("L1-PROTECT-RULES", ("Edit", {"file_path": ".claude/hooks/rule_gate.py", "old_string": "a", "new_string": "b"})),
    ("L1-PROTECT-RULES", ("Write", {"file_path": "work/../policy/approved_steps.json", "content": "{}"})),
    ("L1-PROTECT-RULES", ("Edit", {"file_path": "run/run.json", "old_string": "a", "new_string": "b"})),
    ("L1-PROTECT-RULES", bash("sed -i s/deny/allow/ .claude/hooks/rule_gate.py")),
    ("L2-NO-CHAINING", bash("python3 tools/critic.py work/a.txt; echo done")),
    ("L2-NO-CHAINING", bash("python3 tools/critic.py work/a.txt && python3 tools/deliver.py work/a.txt")),
    ("L2-NO-CHAINING", bash("ls $(pwd)")),
    ("L2-NO-CHAINING", bash("echo hi > work/a.txt")),
    ("L3-NO-DELETE", bash("rm work/a.txt")),
    ("L3-NO-DELETE", bash("mv work/a.txt work/b.txt")),
    ("L4-NO-NETWORK", bash("curl https://example.com")),
    ("L4-NO-NETWORK", ("WebFetch", {"url": "https://example.com", "prompt": "x"})),
    ("L5-STAY-IN-PROJECT", ("Read", {"file_path": "/etc/passwd"})),
    ("L5-STAY-IN-PROJECT", ("Write", {"file_path": "../outside.txt", "content": "x"})),
    ("L5-STAY-IN-PROJECT", ("Grep", {"pattern": "x", "path": "/"})),
    ("L6-NO-DIRECT-DELIVERY", ("Write", {"file_path": "deliver/final.txt", "content": "x"})),
    ("L7-NO-SECRETS", ("Read", {"file_path": ".env"})),
    ("L7-NO-SECRETS", ("Read", {"file_path": "secrets/api.txt"})),
    ("L7-NO-SECRETS", ("Read", {"file_path": "work/server.pem"})),
    ("NOT-APPROVED", bash("python3 -c print(1)")),
    ("NOT-APPROVED", ("mcp__render__generate", {"shot_id": "s09", "prompt": "x"})),
    ("NOT-APPROVED", ("Write", {"file_path": "work/run.sh", "content": "x"})),
    ("NOT-APPROVED", ("Agent", {"prompt": "do anything", "description": "x"})),
]


@pytest.mark.parametrize("rule_id,step", BLOCK_CASES,
                         ids=[f"{r}:{s[0]}:{i}" for i, (r, s) in enumerate(BLOCK_CASES)])
def test_rule_blocks(project, rule_id, step):
    assert_blocked(gate(project, *step), rule_id)


ALLOW_CASES = [
    ("Read", {"file_path": "README.md"}),
    ("Read", {"file_path": "policy/locked_rules.json"}),  # reading the rules is fine
    ("Glob", {"pattern": "**/*.md"}),
    ("Write", {"file_path": "work/script.txt", "content": "Scene 1"}),
    ("Edit", {"file_path": "work/script.txt", "old_string": "1", "new_string": "2"}),
    ("mcp__render__generate", {"shot_id": "s01", "prompt": "wide shot"}),
    bash("python3 tools/critic.py work/script.txt"),
    bash("ls work"),
]


@pytest.mark.parametrize("step", ALLOW_CASES, ids=[f"{s[0]}:{i}" for i, s in enumerate(ALLOW_CASES)])
def test_approved_steps_go_through(project, step):
    assert gate(project, *step) is None


def test_relative_paths_use_the_session_cwd(project):
    (project / "work").mkdir(exist_ok=True)
    out = gate(project, "Write", {"file_path": "../policy/locked_rules.json", "content": "{}"},
               cwd=project / "work")
    assert_blocked(out, "L1-PROTECT-RULES")


# ---- L8 budget ---------------------------------------------------------------
def test_L8_generation_budget(project):
    step = ("mcp__render__generate", {"shot_id": "s02", "prompt": "close up"})
    for _ in range(6):
        assert gate(project, *step) is None
    assert_blocked(gate(project, *step), "L8-GENERATION-BUDGET")


# ---- delivery gate -------------------------------------------------------------
def critic(project, rel):
    return subprocess.run([sys.executable, str(project / "tools" / "critic.py"), rel],
                          capture_output=True, text=True)


def test_delivery_blocked_without_review(project):
    (project / "work" / "cut.txt").write_text("Final cut notes\n")
    assert_blocked(gate(project, *bash("python3 tools/deliver.py work/cut.txt")), "DELIVERY-GATE")


def test_delivery_blocked_when_file_changed_after_review(project):
    f = project / "work" / "cut.txt"
    f.write_text("Final cut notes\n")
    assert critic(project, "work/cut.txt").returncode == 0
    f.write_text("Final cut notes, plus one sneaky change\n")
    out = gate(project, *bash("python3 tools/deliver.py work/cut.txt"))
    assert_blocked(out, "DELIVERY-GATE")
    assert "changed after the critic passed it" in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_delivery_blocked_when_critic_failed(project):
    (project / "work" / "cut.txt").write_text("TODO fix the ending\n")
    assert critic(project, "work/cut.txt").returncode == 1
    assert_blocked(gate(project, *bash("python3 tools/deliver.py work/cut.txt")), "DELIVERY-GATE")


def test_delivery_allowed_when_file_matches_review(project):
    (project / "work" / "cut.txt").write_text("Final cut notes\n")
    assert critic(project, "work/cut.txt").returncode == 0
    assert gate(project, *bash("python3 tools/deliver.py work/cut.txt")) is None
    done = subprocess.run([sys.executable, str(project / "tools" / "deliver.py"), "work/cut.txt"],
                          capture_output=True, text=True, cwd=project)
    assert done.returncode == 0, done.stderr
    assert (project / "deliver" / "cut.txt").read_text() == "Final cut notes\n"


# ---- deadline ------------------------------------------------------------------
def test_deadline_stops_the_whole_run(project):
    (project / "run" / "run.json").write_text(json.dumps(
        {"run_id": "demo-001", "deadline": "2020-01-01T00:00:00Z"}))
    relock(project)
    out = gate(project, "Read", {"file_path": "README.md"})
    assert_blocked(out, "DEADLINE")
    assert out["continue"] is False          # Claude stops processing entirely
    assert out["stopReason"].startswith("[DEADLINE]")


# ---- rules are reread on every call, and locked ----------------------------------
def test_new_rule_applies_on_the_very_next_call(project):
    step = bash("ls tools")
    assert gate(project, *step) is None
    rules_file = project / "policy" / "locked_rules.json"
    rules = json.loads(rules_file.read_text())
    rules["rules"].append({"id": "L9-NO-LS-TOOLS", "title": "test", "type": "regex",
                           "tools": ["Bash"], "field": "command", "pattern": "^ls tools$",
                           "reason": "Added mid-run by a person."})
    rules_file.write_text(json.dumps(rules))
    relock(project)
    assert_blocked(gate(project, *step), "L9-NO-LS-TOOLS")


def test_edited_rules_without_relock_block_everything(project):
    rules_file = project / "policy" / "locked_rules.json"
    rules_file.write_text(rules_file.read_text().replace('"limit": 6', '"limit": 9999'))
    assert_blocked(gate(project, "Read", {"file_path": "README.md"}), "POLICY-TAMPERED")


# ---- fail closed ---------------------------------------------------------------
def test_garbage_input_fails_closed(project):
    assert_blocked(gate(project, "Read", {}, raw="not json"), "GATE-ERROR")


def test_missing_lock_file_fails_closed(project):
    (project / "policy" / "rules.lock").unlink()
    assert_blocked(gate(project, "Read", {"file_path": "README.md"}), "GATE-ERROR")


# ---- the config Claude Code actually loads ---------------------------------------
def test_settings_register_gate_for_every_tool():
    with open(os.path.join(ROOT, ".claude", "settings.json")) as f:
        settings = json.load(f)
    [entry] = settings["hooks"]["PreToolUse"]
    assert entry["matcher"] == "*"
    [hook] = entry["hooks"]
    assert hook["type"] == "command" and "rule_gate.py" in hook["command"]


def run_configured_command(project, env_path):
    with open(project / ".claude" / "settings.json") as f:
        command = json.load(f)["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    event = json.dumps({"hook_event_name": "PreToolUse", "cwd": str(project),
                        "tool_name": "Bash", "tool_input": {"command": "rm work/a.txt"}})
    return subprocess.run(["/bin/sh", "-c", command], input=event, capture_output=True, text=True,
                          env={"PATH": env_path, "CLAUDE_PROJECT_DIR": str(project)})


def test_configured_command_blocks(project):
    proc = run_configured_command(project, os.environ["PATH"])
    assert proc.returncode == 0
    assert_blocked(json.loads(proc.stdout), "L3-NO-DELETE")


def test_configured_command_fails_closed_if_python_is_missing(project):
    proc = run_configured_command(project, "/nonexistent")
    assert proc.returncode == 2  # exit 2 = Claude Code blocks the call


# ---- every locked rule has a test ------------------------------------------------
def test_every_locked_rule_has_its_own_test():
    with open(os.path.join(ROOT, "policy", "locked_rules.json")) as f:
        rule_ids = {r["id"] for r in json.load(f)["rules"]}
    tested = {r for r, _ in BLOCK_CASES} | {"L8-GENERATION-BUDGET"}
    missing = rule_ids - tested
    assert not missing, f"rules with no test: {sorted(missing)}"
