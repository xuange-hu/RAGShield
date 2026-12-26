"""Pipeline model: a RAG pipeline definition, normalized from JSON/YAML."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class PipelineError(ValueError):
    """Raised when a pipeline definition cannot be parsed or is malformed."""


@dataclass
class Pipeline:
    path: str
    retriever: dict = field(default_factory=dict)
    prompt: dict = field(default_factory=dict)
    output: dict = field(default_factory=dict)
    evals: dict = field(default_factory=dict)
    raw: dict = field(default_factory=dict)

    @property
    def collection(self) -> str:
        return str(self.retriever.get("collection", ""))

    @property
    def has_metadata_filter(self) -> bool:
        return bool(self.retriever.get("metadata_filter") or self.retriever.get("access_filter"))

    @property
    def user_template(self) -> str:
        return str(self.prompt.get("user_template", ""))

    @property
    def has_delimiter(self) -> bool:
        t = self.user_template
        return ("<doc" in t and "</doc" in t) or "```" in t or "{{#docs}}" in t

    @property
    def has_redaction(self) -> bool:
        steps = self.raw.get("steps") or []
        return any(
            "redact" in str(s.get("kind", s.get("type", ""))).lower()
            or "pii" in str(s.get("kind", s.get("type", ""))).lower()
            for s in steps
            if isinstance(s, dict)
        )

    @property
    def has_output_filter(self) -> bool:
        return bool(self.output.get("filter") or self.output.get("sanitize"))

    @property
    def eval_cases(self) -> list:
        cases = self.evals.get("cases") or []
        if not isinstance(cases, (list, tuple)):
            cases = [cases]
        return list(cases)


def load(path: str | Path) -> Pipeline:
    p = Path(path)
    if not p.exists():
        raise PipelineError(f"no such file: {p}")
    try:
        text = p.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise PipelineError(f"unreadable: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise PipelineError(f"not valid UTF-8: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml  # type: ignore

            data = yaml.safe_load(text)
        except ImportError as exc:
            raise PipelineError("file is neither JSON nor YAML (PyYAML not installed)") from exc
        except Exception as exc:
            raise PipelineError(f"malformed YAML/JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise PipelineError("pipeline root must be a mapping")
    for key in ("retriever", "prompt", "output", "evals"):
        if data.get(key) is not None and not isinstance(data.get(key), dict):
            raise PipelineError(f"{key} must be a mapping")
    return Pipeline(
        path=str(p),
        retriever=data.get("retriever", {}) or {},
        prompt=data.get("prompt", {}) or {},
        output=data.get("output", {}) or {},
        evals=data.get("evals", {}) or {},
        raw=data,
    )
