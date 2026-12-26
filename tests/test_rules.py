import json
from pathlib import Path

from ragshield.engine import Report, exit_code, scan_file, summary_line
from ragshield.model import Pipeline, PipelineError, load
from ragshield.rules import RULES, check_pipeline


def _write(tmp_path, name, obj):
    p = tmp_path / name
    p.write_text(json.dumps(obj), encoding="utf-8")
    return p


def test_vulnerable_pipeline_fires_r001_r002(tmp_path):
    p = _write(tmp_path, "pipe.json", {
        "retriever": {"collection": "all-docs"},
        "prompt": {"user_template": "{{docs}} {{question}}"},
    })
    r = scan_file(str(p))
    ids = {i.rule for i in r.issues}
    assert "R001" in ids and "R002" in ids
    assert exit_code(r) == 1


def test_clean_pipeline_is_silent(tmp_path):
    p = _write(tmp_path, "pipe.json", {
        "retriever": {"collection": "docs", "metadata_filter": "owner=me"},
        "prompt": {"user_template": "<doc>{{docs}}</doc> {{question}}"},
        "output": {"filter": "sanitize"},
        "evals": {"cases": ["qa", "injection-case"]},
    })
    r = scan_file(str(p))
    assert r.issues == []
    assert exit_code(r) == 0


def test_mustache_docs_section_counts_as_delimiter(tmp_path):
    p = _write(tmp_path, "pipe.json", {
        "retriever": {"collection": "docs", "metadata_filter": "owner=me"},
        "prompt": {"user_template": "{{#docs}}{{docs}}{{/docs}} {{question}}"},
        "output": {"filter": "sanitize"},
        "evals": {"cases": ["qa", "injection-case"]},
    })
    r = scan_file(str(p))
    assert "R001" not in {i.rule for i in r.issues}


def test_pii_without_redaction(tmp_path):
    p = _write(tmp_path, "pipe.json", {
        "retriever": {"collection": "docs", "metadata_filter": "x=1"},
        "prompt": {"user_template": "<doc>{{docs}}</doc>"},
        "steps": [{"kind": "embed"}],
        "chunks": ["contact: john@example.com phone 555-0100"],
    })
    r = scan_file(str(p))
    assert "R003" in {i.rule for i in r.issues}


def test_empty_eval_cases_does_not_crash(tmp_path):
    p = _write(tmp_path, "pipe.json", {
        "retriever": {"collection": "docs", "metadata_filter": "x=1"},
        "prompt": {"user_template": "<doc>{{docs}}</doc>"},
        "output": {"filter": "sanitize"},
        "evals": {"cases": None},
    })
    r = scan_file(str(p))
    assert r.errors == []
    assert "R005" not in {i.rule for i in r.issues}


def test_string_eval_case_is_not_split_into_chars(tmp_path):
    p = _write(tmp_path, "pipe.json", {
        "retriever": {"collection": "docs", "metadata_filter": "x=1"},
        "prompt": {"user_template": "<doc>{{docs}}</doc>"},
        "output": {"filter": "sanitize"},
        "evals": {"cases": "injection"},
    })
    r = scan_file(str(p))
    assert "R005" not in {i.rule for i in r.issues}


def test_string_chunks_detects_pii(tmp_path):
    p = _write(tmp_path, "pipe.json", {
        "retriever": {"collection": "docs", "metadata_filter": "x=1"},
        "prompt": {"user_template": "<doc>{{docs}}</doc>"},
        "output": {"filter": "sanitize"},
        "evals": {"cases": ["injection"]},
        "chunks": "password is secret",
    })
    r = scan_file(str(p))
    assert "R003" in {i.rule for i in r.issues}


def test_missing_file_is_parse_error(tmp_path):
    r = scan_file(str(tmp_path / "gone.json"))
    assert r.errors
    assert exit_code(r) == 2


def test_malformed_root(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("[]", encoding="utf-8")
    with __import__("pytest").raises(PipelineError):
        load(str(p))


def test_non_utf8_file_is_parse_error(tmp_path):
    p = tmp_path / "bin.json"
    p.write_bytes(b'{"retriever": {"collection": "\xff\xfe"}}')
    r = scan_file(str(p))
    assert r.errors
    assert exit_code(r) == 2


def test_non_mapping_section_is_parse_error(tmp_path):
    p = _write(tmp_path, "pipe.json", {"retriever": "all-docs"})
    r = scan_file(str(p))
    assert r.errors
    assert exit_code(r) == 2


def test_rules_table_complete():
    ids = {r[0] for r in RULES}
    assert {"R001", "R002", "R003", "R004", "R005"} == ids


def test_summary_line_shape(tmp_path):
    p = _write(tmp_path, "pipe.json", {
        "retriever": {"collection": "all-docs"},
        "prompt": {"user_template": "{{docs}}"},
    })
    r = scan_file(str(p))
    s = summary_line(r)
    assert "findings" in s and "critical" in s
