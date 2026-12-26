import json
from pathlib import Path

from ragshield.cli import main


def _write(tmp_path, name, obj):
    p = tmp_path / name
    p.write_text(json.dumps(obj), encoding="utf-8")
    return p


def test_scan_reports_and_exit_code(tmp_path, capsys):
    p = _write(tmp_path, "pipe.json", {
        "retriever": {"collection": "all-docs"},
        "prompt": {"user_template": "{{docs}}"},
    })
    assert main(["scan", str(p)]) == 1
    out = capsys.readouterr().out
    assert "R001" in out and "R002" in out


def test_scan_clean_exit_zero(tmp_path, capsys):
    p = _write(tmp_path, "pipe.json", {
        "retriever": {"collection": "docs", "metadata_filter": "a=1"},
        "prompt": {"user_template": "<doc>{{docs}}</doc>"},
        "output": {"filter": "x"},
        "evals": {"cases": ["injection"]},
    })
    assert main(["scan", str(p)]) == 0


def test_missing_path_exit_two(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "gone.json")]) == 2
    err = capsys.readouterr().err
    assert "no such file" in err


def test_non_utf8_file_exit_two(tmp_path, capsys):
    p = tmp_path / "bin.json"
    p.write_bytes(b"\xff\xfe")
    assert main(["scan", str(p)]) == 2
    err = capsys.readouterr().err
    assert "not valid UTF-8" in err


def test_rules_subcommand(tmp_path, capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "R001" in out and "R005" in out


def test_no_command_is_usage_error(capsys):
    import pytest

    with pytest.raises(SystemExit):
        main([])
