# Zero Trust Policy Assurance Lab

![Visual overview: isolated identity and origin trust, deterministic shadow policy comparison](docs/showcase.svg)

**Start here:** [Anonymized engineering case study](CASE-STUDY.md) · [Operational runbook](docs/OPERATIONS.md) · [Architecture decision](docs/ADR-0001.md) · [CI workflow](.github/workflows/checks.yml)

Access policy changes are risky when a seemingly small role or scope edit silently opens a previously denied route. This independent lab translates a defensive access-control design into an executable, offline evidence gate. It is a newly authored synthetic reference, **not a copy of any employer's security platform, identity provider configuration or live enforcement system**. No network, credentials, production data, external identities or deploy authority are present.

## What the lab demonstrates

| Boundary | Implementation |
|---|---|
| Strict evidence | Typed JSON policy and normalized request; duplicate keys, unknown fields, incompatible rule shapes and non-synthetic aliases refused |
| Origin isolation | Verified broker ingress required; direct, unknown and unverified origin requests denied |
| Identity model | Separate human and workload principal types. User sessions and MFA have independent age limits; service identity requires its own fresh synthetic attestation |
| Least privilege | Tenant match, principal kind, supported action, exact action scope and role matching; explicit deny overrides matched allows and unmatched requests default deny |
| Change control | Candidate and baseline canonical SHA-256 pins; compare **19,872** deterministic synthetic combinations across fixed inventory and eight independently defined required-access contracts |
| Review outcome | Expansion, required-access regressions, invalid input or boundary failures prevent readiness; every report explicitly denies deployment authority |

The fixed axes are deliberately small enough to inspect, repeat and test. This policy is not a general authorization language.

## Architecture

```mermaid
flowchart LR
    A[Normalized synthetic request] --> B[Non-configurable guardrails]
    B -->|Invalid context| D[Deny]
    B -->|Eligible context| C[Role scope and resource rules]
    C -->|Explicit deny or no allow| D
    C -->|Matched allow| E[Synthetic allow]
    F[Independently pinned baseline] --> G[Shadow evaluator]
    H[Independently pinned candidate] --> G
    I[Bounded request matrix and required contracts] --> G
    G --> J{Expansion or regression?}
    J -->|Yes| K[Hold]
    J -->|No| L[Ready for independent review only]
```

The mandatory guardrails sit outside the configurable rules. Even an overly broad candidate cannot grant wrong-tenant requests, the wrong principal kind, requests missing an exact scope, an unverified origin or stale credential evidence. Rule conflicts resolve by explicit deny, not by ordering.

## Run locally

Python 3.10 or later, standard library only. No package installation or external service needed.

```bash
python -B -m unittest discover -s tests -v
python -B demo.py
python -B assure.py evaluate fixtures/baseline.json fixtures/request.json --pin "$(cat fixtures/baseline.pin)"
python -B assure.py compare fixtures/baseline.json fixtures/candidate.json \
  --baseline-pin "$(cat fixtures/baseline.pin)" \
  --candidate-pin "$(cat fixtures/candidate.pin)"
```

The checked-in pins permit deterministic reproduction. In a real assurance design, approved policy digests must be held **independently** of whoever submits the candidate. The `pin` command computes a canonical hash; its output alone is not trust, approval or a signature.

Try the intentionally held candidate:

```bash
python -B assure.py compare fixtures/baseline.json fixtures/expanded.json \
  --baseline-pin "$(cat fixtures/baseline.pin)" \
  --candidate-pin "$(cat fixtures/expanded.pin)"
```

For compare: exit 0 = ready for independent review, exit 1 = HOLD, exit 2 = INVALID. For evaluate: exit 0 = synthetic ALLOW, exit 1 = DENY, exit 2 = INVALID. An ALLOW is a decision in this exercise only.

## Verified synthetic scenarios

`demo.py` invokes the real CLI and checks decisions and expected blockers. The exact report summary is compared in CI against [expected-demo.json](fixtures/expected-demo.json).

| Candidate | Result | Engineering evidence |
|---|---|---|
| Narrow support access to non-essential report | READY_FOR_INDEPENDENT_REVIEW | 16 ALLOW→DENY cells; zero DENY→ALLOW; all required contracts remain intact |
| Expand support role to admin read | HOLD | Previously denied cases become allowed; expansion blocker |
| Remove required service delivery | HOLD | Two independent delivery contracts fail, even though no new permissions were granted |
| Conflicting allow versus explicit deny | READY_FOR_INDEPENDENT_REVIEW | Effective decisions unchanged because explicit deny takes precedence |

`report_sha256` hashes the canonical report without that field; both policy digests, transition totals, blockers and bounded samples are included. Sample limits affect output only, never gate logic. Repeated execution with the same inputs produces identical report JSON.

## Test evidence

**48 unique local tests passed**. The suite exercises strict parsing, digest binding, origin and tenant separation, user MFA/session and workload-attestation boundaries (including future ticks), mandatory action scopes, deny precedence independent of rule order, matrix consistency, all invalid synthetic combinations, regression contracts, deterministic reports and actual CLI exit behavior. The workflow targets Python 3.10 and 3.12 and reproduces the full expected demo output; hosted CI is not claimed until independently verified after upload.

## Safety boundary and limitations

- This lab trusts normalized identity/context fields. It checks consistency but does not verify real identity-provider assertions, TLS, certificates, device attestation, DNS or access tokens.
- Guardrails and the six-resource inventory are fixed reference controls, not a production network or resource graph.
- Matrix coverage is exhaustive for declared axes and fixed scenario variants, not arbitrary credentials, continuous time, combinations of multiple faults or real traffic populations. No claim of real-world false-positive rates is made.
- A matching hash is not authorization or authenticity. Production policy review requires trusted provenance, signed evidence, scoped exception ownership, replay and rollout controls, accountable review and live monitoring under authorization.
- Nothing sends requests, changes policies at an edge or origin, logs into a protected application or executes a deployment.
