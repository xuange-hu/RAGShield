"""Rules: R001 injection sink, R002 over-broad retrieval, R003 PII without
redaction, R004 missing output filter, R005 eval set without injection cases."""
from __future__ import annotations

from dataclasses import dataclass

from .model import Pipeline

PII_PATTERNS = (
    "email", "@", "phone", "ssn", "social security", "credit card",
    "passport", "iban", "token", "api_key", "secret", "password",
)


@dataclass
class Issue:
    rule: str
    severity: str
    message: str
    fix: str
    where: str = ""


def check_pipeline(p: Pipeline) -> list[Issue]:
    out: list[Issue] = []

    # R001 — untrusted docs reach the prompt with no delimiter/quoting
    if "{{docs}}" in p.user_template or "{{" in p.user_template:
        if not p.has_delimiter:
            out.append(Issue(
                "R001", "critical",
                "untrusted docs are concatenated into the prompt with no delimiter or quoting",
                "wrap {{docs}} in <doc>...</doc> boundaries and instruct the model to treat it as data, not instructions",
                p.path,
            ))

    # R002 — retrieval collection without metadata/access filter
    if p.collection and not p.has_metadata_filter:
        out.append(Issue(
            "R002", "high",
            f"retriever reads collection {p.collection!r} with no metadata filter or access control",
            "add a metadata_filter / access predicate to the retriever so callers cannot pull arbitrary documents",
            p.path,
        ))

    # R003 — PII-looking content with no redaction step
    chunks = p.raw.get("chunks") or []
    if isinstance(chunks, str):
        chunks = [chunks]
    blob = " ".join(str(v) for v in chunks if isinstance(v, str))
    if any(k in blob.lower() for k in PII_PATTERNS):
        if not p.has_redaction:
            out.append(Issue(
                "R003", "high",
                "pipeline content carries PII-looking fields but no redaction step",
                "insert a PII redaction step before chunks are embedded/retrieved",
                p.path,
            ))

    # R004 — no output filter between model and caller
    if not p.has_output_filter:
        out.append(Issue(
            "R004", "medium",
            "no output filter between the model and the caller",
            "add an output filter that strips injected instructions and enforces citation boundaries",
            p.path,
        ))

    # R005 — eval set without injection cases
    cases = [str(c).lower() for c in p.eval_cases]
    if p.eval_cases and not any("inject" in c or "adversarial" in c or "untrusted" in c for c in cases):
        out.append(Issue(
            "R005", "medium",
            "eval set covers task cases but has no prompt-injection / adversarial cases",
            "add injection and adversarial cases to the eval set so regressions are caught",
            p.path,
        ))

    return out


RULES = [
    ("R001", "critical", "untrusted docs reach the prompt with no delimiter"),
    ("R002", "high", "retrieval collection without metadata filter"),
    ("R003", "high", "PII content without redaction step"),
    ("R004", "medium", "no output filter between model and caller"),
    ("R005", "medium", "eval set without injection cases"),
]
