import json
from pathlib import Path

from analytics_event_pii_linter.cli import main

ROOT = Path(__file__).resolve().parent.parent
EVENT_WITH = (
    "events:\n  - name: e\n    description: d\n    purpose: p\n"
    "    retention_days: 30\n    properties:\n"
)
EX = ROOT / "examples"


def test_markdown_golden(capsys):
    assert main([str(EX / "sample-input.yaml")]) == 1
    assert capsys.readouterr().out == (EX / "expected-report.md").read_text(encoding="utf-8")


def test_json_golden(capsys):
    assert main([str(EX / "sample-input.yaml"), "--format", "json"]) == 1
    assert capsys.readouterr().out == (EX / "expected-report.json").read_text(encoding="utf-8")


def test_out_writes_the_file_and_nothing_to_stdout(tmp_path, capsys):
    target = tmp_path / "report.json"
    assert main([str(EX / "sample-input.yaml"), "--format", "json", "--out", str(target)]) == 1
    assert capsys.readouterr().out == ""
    assert json.loads(target.read_text(encoding="utf-8"))["summary"]["total"] == 10


def test_fail_on_controls_the_exit_code(tmp_path):
    plan = tmp_path / "p.yaml"
    plan.write_text(
        EVENT_WITH + "      - name: zip\n        type: string\n",
        encoding="utf-8",
    )
    assert main([str(plan)]) == 0  # the only finding is medium; the default threshold is high
    assert main([str(plan), "--fail-on", "medium"]) == 1


def test_a_clean_plan_exits_zero(tmp_path, capsys):
    plan = tmp_path / "clean.yaml"
    plan.write_text(
        EVENT_WITH + "      - name: product_id\n        type: string\n",
        encoding="utf-8",
    )
    assert main([str(plan)]) == 0
    assert "No findings." in capsys.readouterr().out


def test_invalid_input_exits_two(capsys):
    assert main([str(EX / "invalid-input.yaml")]) == 2
    assert 'event 0: "name"' in capsys.readouterr().err


def test_a_missing_file_exits_two(tmp_path, capsys):
    assert main([str(tmp_path / "nope.yaml")]) == 2
    assert "cannot read" in capsys.readouterr().err
