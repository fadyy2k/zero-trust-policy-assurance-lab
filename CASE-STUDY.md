# Case study: predictable access decisions and safe change review

**Engineering focus:** infrastructure security, identity-aware access, risk management and defensive verification.

## Problem and role

In my infrastructure and security management work, I have directed changes to access boundaries for administrative and application services while preserving application authentication and necessary operational access. The challenge is not simply to add more access rules; it is to reduce exposure without breaking legitimate workflows and make residual risk understandable before change.

My role has included defining access requirements for people and services, reviewing scopes and authorized ingress, coordinating implementation with infrastructure and application teams, and requiring explicit acceptance and rollback arrangements before sensitive changes. For administrative systems, the intended separation is access through a trusted boundary plus existing application-level identity controls, rather than substituting a perimeter decision for application authorization.

This description is intentionally generalized. No employer names, source code, private network addresses, actual tenancy relationships, confidential incident details, screenshots or operational measurements are represented. The companion code is a new independent synthetic implementation; it is not the deployed system or evidence of production results.

## Engineering decisions

| Decision | Reason |
|---|---|
| Separate human and workload identity | Human MFA and session policy should not be conflated with machine authentication and its distinct scope. |
| Separate ingress trust from application access | An authorized identity is insufficient if the origin cannot establish that the request came through the required trusted path. |
| Require a resource/tenant/action relationship | Avoid universal roles or broad scope grants detached from a resource owner and intended operation. |
| Prefer explicit deny and default deny | Policy ordering should not turn a restrictive rule into an accidental grant. Unknown cases fail closed. |
| Review policy as data before rollout | Compare the exact intended candidate against the reviewed baseline, including rejected as well as permitted cases. |
| Preserve essential operational contracts | Restriction can be desirable while still disrupting a required workflow. |
| Separate readiness from execution | A favorable analysis is only an input to an authorized change decision. |

## Generalized approach

1. Inventory protected resources and identify required user or workload identities, actions and trust boundaries.
2. Make legitimate access requirements explicit, including required application flows and distinct authorization at the protected service.
3. Normalize and authenticate context before evaluating access. Treat incomplete identity, stale assertion and absent origin evidence separately.
4. Review a candidate under bounded representative cases. Distinguish intentional tightening, unreviewed expansion and interruption of required access.
5. Hold when evidence is insufficient. Review proposed exceptions narrowly rather than weakening broad controls.
6. Keep authorized implementation separate; validate actual rollout and known-good rollback under a scoped process.

A generalized architecture is trusted ingress feeding normalized identity context and a downstream service authorization boundary. Policy review consumes an attributable version and independently defined expected access. It should not acquire production enforcement privileges to evaluate a change.

## Tradeoffs

- Richer conditions add precision but can make policy hard to reason about. The companion restricts vocabulary and makes structural boundaries mandatory.
- Under-specified requests must be denied, but tightening must preserve required workflows. A separate regression contract prevents interpreting every ALLOW-to-DENY as an improvement.
- Enumerated comparisons are repeatable but do not prove a real policy covers a population or all compound failures. A real rollout needs approved observation, minimized telemetry and time-bound monitoring.
- Hashes tie analysis to exact logical data; they do not attest who supplied it or whether the source was authorized. Operational evidence requires authenticated sources and independent retention.
- Fixed tenant, origin and credential-kind controls reduce complexity. A real platform needs independently managed inventory and control ownership for legitimate change.

## Companion lab evidence

Six fictional resources and two fictional tenants are modeled with bounded human and machine roles and scopes. A normalized synthetic request passes guardrails then the rule evaluator; explicit deny precedes allow. A separate comparison checks independently pinned policy versions against a finite matrix and eight static contracts.

Local scenarios demonstrate intentional narrowing, access expansion, removal of trusted service delivery, and conflicting allow/deny decisions. They produce deterministic report hashes, explicit failure conditions and review-only status. **48 local tests and 19,872 synthetic combinations per comparison** are lab results, not measurements of production exposure, availability or real access events.

See [architecture decision](docs/ADR-0001.md) and [operator runbook](docs/OPERATIONS.md). This is a demonstrable explanation of the engineering approach, not an assertion that a particular production rollout succeeded.
