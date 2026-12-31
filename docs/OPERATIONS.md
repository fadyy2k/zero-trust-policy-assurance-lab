# Offline operator runbook

## Scope and prerequisites

Use Python 3.10 or later and the synthetic fixtures. Do not import real access logs, configuration, secrets, tokens, private user records or endpoint details.

## 1. Establish identity

Obtain approved baseline and candidate digests through an independent review path in a real design. In this lab use the checked-in pins. Run `python -B assure.py pin fixtures/candidate.json` to calculate a digest for inspection. Do not automatically replace independently approved pins after mismatch. The evaluator rejects unexpected fields, duplicate keys, non-synthetic aliases, unknown resources, incompatible rule shapes and oversized documents.

## 2. Test and compare

```bash
python -B -m unittest discover -s tests -v
python -B demo.py
python -B assure.py compare fixtures/baseline.json fixtures/candidate.json \
  --baseline-pin "$(cat fixtures/baseline.pin)" \
  --candidate-pin "$(cat fixtures/candidate.pin)" > candidate-report.json
python -B assure.py evaluate fixtures/baseline.json fixtures/request.json --pin "$(cat fixtures/baseline.pin)"
```

Compare returns 0 for ready for review, 1 for HOLD and 2 for invalid. Preserve exact input and report digests with the result, outside the candidate owner's writable location in a real design.

## 3. Review the report

| Finding | Response |
|---|---|
| DENY_TO_ALLOW / ACCESS_EXPANSION | Review affected synthetic role, action and resource separately; do not call expansion approved. |
| ALLOW_TO_DENY | Distinguish intended tightening from service disruption. |
| REQUIRED_ACCESS_REGRESSION | Hold; restore the required contract in the candidate or independently reassess it with the owner. |
| BASELINE_INVARIANT_VIOLATION | Hold; baseline does not meet independent controls. |
| CANDIDATE_GUARDRAIL_VIOLATION | Hold; investigate evaluator/guardrail behavior. |
| INVALID | Preserve failure, validate document shape and approved digest; do not infer a permissive fallback. |
| READY_FOR_INDEPENDENT_REVIEW | Route to accountable reviewer, not deployment. |

Sample limits are bounded 0 to 32 per category; counts are calculated over the whole matrix regardless of displayed samples. The report digest covers chosen sample output too.

## 4. Recovery for authorized operations (concept only)

Maintain independently reviewed prior policy and exact change scope. Establish an approved staged rollout, validate allowed required and prohibited flows, confirm real origin and identity provenance, preserve monitoring and decide rollback thresholds first. If validation fails, halt rollout, retain evidence and apply only the independently approved rollback through its own authorized mechanism.

The program neither applies policy nor sends network requests. Logical ticks and scenario counts are invented inputs; a ready outcome is not production acceptance or proof of provider-side controls.
