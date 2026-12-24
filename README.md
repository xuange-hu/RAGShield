# RAGShield — RAG pipeline security linter

Scan retrieval-augmented generation (RAG) pipeline definitions for the
security issues that matter once a model can be talked into doing things:
untrusted documents concatenated into the prompt, retrieval that ignores
access control, PII riding along in chunks, missing output filters, and
eval sets with no injection cases.

RAG is the attack surface nobody lints. `ragshield` is the lint.

## Install

```bash
pip install ragshield
```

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
$ ragshield scan pipeline.yaml
RAG001  critical  untrusted docs reach the prompt with no delimiter
        fix: wrap {{docs}} in <doc>...</doc> and instruct the model to treat it as data
RAG002  high     retrieval collection 'all-docs' has no metadata filter
        fix: add a metadata_filter / access predicate to the retriever
2 findings (2 error, 0 warning, 0 note)  max error
```

## Test

```bash
python -m pytest -q
```
