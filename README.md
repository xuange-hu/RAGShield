# RAGShield — RAG pipeline security linter

[![ci](https://github.com/xuange-hu/RAGShield/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/RAGShield/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/RAGShield/releases/tag/v1)

Scan retrieval-augmented generation (RAG) pipeline definitions for the
security issues that matter once a model can be talked into doing things:
untrusted documents concatenated into the prompt, retrieval that ignores
access control, PII riding along in chunks, missing output filters, and
eval sets with no injection cases.

RAG is the attack surface nobody lints. `ragshield` is the lint.

## Install

```bash
pip install "ragshield @ git+https://github.com/xuange-hu/RAGShield@v1"
```

或从源码：`git clone https://github.com/xuange-hu/RAGShield && pip install -e .`

## Usage

```bash
# scan a pipeline definition (JSON/YAML)
ragshield scan pipeline.yaml

# scan many, report only new findings
ragshield scan pipelines/ --save-baseline .ragshield-baseline.json

# explain a rule
ragshield rules | grep R003
```

Exit codes: 0 clean · 1 findings · 2 usage/parse error.

## Rules

| ID | Severity | What it catches |
|----|----------|-----------------|
| R001 | critical | Untrusted docs concatenated into the system prompt with no delimiter / quoting (injection sink) |
| R002 | high | Retrieval over a collection with no metadata filter or access control |
| R003 | high | PII-looking content in chunks with no redaction step in the pipeline |
| R004 | medium | No output filter between the model and the caller (no sanitization of model output) |
| R005 | medium | Eval set with no prompt-injection cases |

## Example

```yaml
# pipeline.yaml
retriever:
  collection: "all-docs"          # R002: no metadata filter
  top_k: 20
prompt:
  system: "You are a helpful assistant."   # R001: user docs concatenated below without delimiters
  user_template: "{{docs}} {{question}}"
output:
  # R004: no filter step between model and caller
evals:
  cases: ["qa", "summarize"]      # R005: no injection cases
```

```text
$ ragshield scan demo.json
R001  critical  untrusted docs are concatenated into the prompt with no delimiter or quoting
        fix: wrap {{docs}} in <doc>...</doc> boundaries and instruct the model to treat it as data, not instructions
R002  high  retriever reads collection 'all-docs' with no metadata filter or access control
        fix: add a metadata_filter / access predicate to the retriever so callers cannot pull arbitrary documents
R004  medium  no output filter between the model and the caller
        fix: add an output filter that strips injected instructions and enforces citation boundaries
R005  medium  eval set covers task cases but has no prompt-injection / adversarial cases
        fix: add injection and adversarial cases to the eval set so regressions are caught
demo.json: 4 findings (2 medium, 1 high, 1 critical)
```

## Test

```bash
python -m pytest -q
```
