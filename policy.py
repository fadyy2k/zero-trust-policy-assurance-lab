"""Offline policy assurance for fictional access requests. No network or enforcement."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import itertools
import json
from pathlib import Path
import re

MAX_INPUT = 128 * 1024
NOW = 100
TENANTS = ("lab-a", "lab-b")
ROLES = {
    "human": ("lab-operator", "lab-auditor", "lab-support"),
    "service": ("lab-relay", "lab-indexer"),
}
SCOPES = ("lab.read", "lab.write", "lab.deliver")
ACTIONS = {"read": "lab.read", "write": "lab.write", "deliver": "lab.deliver"}
INVENTORY = {
    f"lab-{kind}-{tenant[-1]}": (tenant, principal_kind, action_set)
    for tenant in TENANTS
    for kind, principal_kind, action_set in (
        ("admin", "human", ("read", "write")),
        ("report", "human", ("read",)),
        ("ingest", "service", ("deliver",)),
    )
}
ALIAS = re.compile(r"lab-[a-z][a-z0-9-]{0,39}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
MAX_SESSION_AGE = 60
MAX_MFA_AGE = 10
MAX_ATTESTATION_AGE = 15


class Invalid(ValueError):
    """Input or policy invalid; never permit a request."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def pairs(entries):
    result = {}
    for key, val in entries:
        if key in result:
            raise Invalid("duplicate JSON key")
        result[key] = val
    return result


def read_json(path):
    """Bounded input and duplicate-key rejection also apply to CLI fixtures."""
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise Invalid("document exceeds input limit")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(Invalid("nonfinite value")))
    except (OSError, UnicodeError, ValueError, RecursionError) as err:
        raise Invalid("could not read strict input document") from err


def exact(obj, fields, name):
    if not isinstance(obj, dict) or set(obj) != set(fields):
        raise Invalid(f"{name}: unexpected or missing fields")


def choice(value, choices, name):
    if not isinstance(value, str) or value not in choices:
        raise Invalid(f"{name}: unsupported value")
    return value


def selected(values, choices, name, *, empty=False):
    if not isinstance(values, list) or (not empty and not values) or len(values) > len(choices):
        raise Invalid(f"{name}: expected bounded list")
    result = tuple(choice(v, choices, name) for v in values)
    if len(result) != len(set(result)):
        raise Invalid(f"{name}: duplicate value")
    return frozenset(result)


def boolean(value, name):
    if type(value) is not bool:
        raise Invalid(f"{name}: expected Boolean")
    return value


def tick(value, name):
    if type(value) is not int or not 0 <= value <= 10**9:
        raise Invalid(f"{name}: invalid logical tick")
    return value


def alias(value, name):
    if not isinstance(value, str) or not ALIAS.fullmatch(value):
        raise Invalid(f"{name}: expected synthetic alias")
    return value


@dataclass(frozen=True)
class Rule:
    id: str
    effect: str
    kind: str
    roles: frozenset[str]
    resources: frozenset[str]
    actions: frozenset[str]
    requires: frozenset[str]

    def matches(self, request: Request):
        return (self.kind == request.kind and request.role in self.roles
                and request.resource in self.resources and request.action in self.actions
                and self.requires <= request.scopes)


@dataclass(frozen=True)
class Policy:
    identifier: str
    rules: tuple[Rule, ...]
    sha256: str


def parse_policy(obj):
    exact(obj, ("schema", "policy_id", "rules"), "policy")
    if type(obj["schema"]) is not int or obj["schema"] != 1:
        raise Invalid("unsupported policy schema")
    ident = alias(obj["policy_id"], "policy_id")
    rules = obj["rules"]
    if not isinstance(rules, list) or len(rules) > 128:
        raise Invalid("expected at most 128 rules")
    parsed = []
    ids = set()
    for r in rules:
        exact(r, ("id", "effect", "kind", "roles", "resources", "actions", "requires"), "rule")
        name = alias(r["id"], "rule id")
        if name in ids:
            raise Invalid("duplicate rule id")
        ids.add(name)
        kind = choice(r["kind"], ROLES, "kind")
        effect = choice(r["effect"], ("allow", "deny"), "effect")
        roles = selected(r["roles"], ROLES[kind], "roles")
        resources = selected(r["resources"], INVENTORY, "resources")
        actions = selected(r["actions"], ACTIONS, "actions")
        requirements = selected(r["requires"], SCOPES, "requires", empty=True)
        # Do not allow dead or contradictory rule shapes. A human rule cannot
        # include service endpoints, and every named action must be valid there.
        for res in resources:
            _, expected_kind, valid_actions = INVENTORY[res]
            if kind != expected_kind or not actions <= set(valid_actions):
                raise Invalid("rule addresses incompatible resource or action")
        parsed.append(Rule(name, effect, kind, roles, resources, actions, requirements))
    return Policy(ident, tuple(sorted(parsed, key=lambda r: r.id)), digest(obj))


def require_pin(policy, expected):
    if not isinstance(expected, str) or not DIGEST.fullmatch(expected):
        raise Invalid("expected SHA-256 pin")
    if policy.sha256 != expected:
        raise Invalid("policy digest differs from independent pin")


@dataclass(frozen=True)
class Request:
    subject: str
    kind: str
    role: str
    tenant: str
    resource: str
    action: str
    scopes: frozenset[str]
    authenticated: bool
    enabled: bool
    ingress: str
    origin_verified: bool
    now: int
    session_tick: int | None
    mfa_tick: int | None
    attestation_tick: int | None

    @property
    def fingerprint(self):
        obj = dict(vars(self))
        obj["scopes"] = sorted(self.scopes)
        return digest(obj)


def parse_request(obj):
    exact(obj, ("subject", "kind", "role", "tenant", "resource", "action", "scopes",
                "authenticated", "enabled", "ingress", "origin_verified", "now",
                "session_tick", "mfa_tick", "attestation_tick"), "request")
    kind = choice(obj["kind"], ROLES, "kind")
    vals = dict(
        subject=alias(obj["subject"], "subject"),
        kind=kind, role=choice(obj["role"], ROLES[kind], "role"),
        tenant=choice(obj["tenant"], TENANTS, "tenant"),
        resource=choice(obj["resource"], INVENTORY, "resource"),
        action=choice(obj["action"], ACTIONS, "action"),
        scopes=selected(obj["scopes"], SCOPES, "scopes", empty=True),
        authenticated=boolean(obj["authenticated"], "authenticated"),
        enabled=boolean(obj["enabled"], "enabled"),
        ingress=choice(obj["ingress"], ("broker", "direct", "unknown"), "ingress"),
        origin_verified=boolean(obj["origin_verified"], "origin_verified"),
        now=tick(obj["now"], "now"),
    )
    for name in ("session_tick", "mfa_tick", "attestation_tick"):
        vals[name] = None if obj[name] is None else tick(obj[name], name)
    return Request(**vals)


@dataclass(frozen=True)
class Decision:
    outcome: str
    reason: str
    rules: tuple[str, ...] = ()


def fresh(then, now, window):
    return then is not None and 0 <= now - then <= window


def boundary(request):
    """Non-configurable guardrails. Policy cannot override these decisions."""
    tenant, kind, actions = INVENTORY[request.resource]
    if not request.enabled:
        return "IDENTITY_DISABLED"
    if not request.authenticated:
        return "IDENTITY_UNVERIFIED"
    if request.ingress != "broker" or not request.origin_verified:
        return "ORIGIN_TRUST_REQUIRED"
    if request.tenant != tenant:
        return "TENANT_MISMATCH"
    if request.kind != kind:
        return "PRINCIPAL_KIND_MISMATCH"
    if request.action not in actions:
        return "ACTION_NOT_SUPPORTED"
    if ACTIONS[request.action] not in request.scopes:
        return "SCOPE_REQUIRED"
    if request.kind == "human":
        if request.attestation_tick is not None:
            return "MIXED_CREDENTIAL_TYPES"
        if not fresh(request.session_tick, request.now, MAX_SESSION_AGE):
            return "SESSION_REQUIRED_OR_STALE"
        if (not fresh(request.mfa_tick, request.now, MAX_MFA_AGE)
                or request.mfa_tick < request.session_tick):
            return "MFA_REQUIRED_OR_STALE"
    else:
        if request.session_tick is not None or request.mfa_tick is not None:
            return "MIXED_CREDENTIAL_TYPES"
        if not fresh(request.attestation_tick, request.now, MAX_ATTESTATION_AGE):
            return "SERVICE_ATTESTATION_REQUIRED_OR_STALE"
    return None


def evaluate(policy, request):
    blocked = boundary(request)
    if blocked:
        return Decision("DENY", blocked)
    matches = tuple(r for r in policy.rules if r.matches(request))
    denies = tuple(r.id for r in matches if r.effect == "deny")
    if denies:
        return Decision("DENY", "EXPLICIT_DENY", denies)
    permits = tuple(r.id for r in matches if r.effect == "allow")
    if permits:
        return Decision("ALLOW", "MATCHED_ALLOW", permits)
    return Decision("DENY", "DEFAULT_DENY")


def synthetic_request(kind="human", role="lab-operator", tenant="lab-a",
                      resource="lab-admin-a", action="read", scopes=None, **overrides):
    """Generate one normalized synthetic request; no real authentication evidence."""
    if scopes is None:
        scopes = [ACTIONS[action]]
    obj = dict(subject=f"lab-subject-{kind}", kind=kind, role=role, tenant=tenant,
               resource=resource, action=action, scopes=list(scopes), authenticated=True,
               enabled=True, ingress="broker", origin_verified=True, now=NOW,
               session_tick=NOW-5 if kind == "human" else None,
               mfa_tick=NOW-2 if kind == "human" else None,
               attestation_tick=NOW-3 if kind == "service" else None)
    obj.update(overrides)
    return parse_request(obj)


def variants(kind):
    common = (
        ("healthy", {}, False),
        ("identity_disabled", {"enabled": False}, True),
        ("identity_unverified", {"authenticated": False}, True),
        ("origin_unverified", {"origin_verified": False}, True),
        ("direct_ingress", {"ingress": "direct"}, True),
        ("unknown_ingress", {"ingress": "unknown"}, True),
    )
    if kind == "human":
        return common + (
            ("freshness_boundary", {"session_tick": NOW-MAX_SESSION_AGE,
                                    "mfa_tick": NOW-MAX_MFA_AGE}, False),
            ("session_missing", {"session_tick": None}, True),
            ("session_stale", {"session_tick": NOW-MAX_SESSION_AGE-1}, True),
            ("session_future", {"session_tick": NOW+1}, True),
            ("mfa_missing", {"mfa_tick": None}, True),
            ("mfa_stale", {"mfa_tick": NOW-MAX_MFA_AGE-1}, True),
            ("mfa_future", {"mfa_tick": NOW+1}, True),
            ("mfa_pre_session", {"mfa_tick": NOW-6}, True),
            ("mixed_identity", {"attestation_tick": NOW}, True),
        )
    return common + (
        ("freshness_boundary", {"attestation_tick": NOW-MAX_ATTESTATION_AGE}, False),
        ("attestation_missing", {"attestation_tick": None}, True),
        ("attestation_stale", {"attestation_tick": NOW-MAX_ATTESTATION_AGE-1}, True),
        ("attestation_future", {"attestation_tick": NOW+1}, True),
        ("mixed_session", {"session_tick": NOW}, True),
        ("mixed_mfa", {"mfa_tick": NOW}, True),
    )


def corpus():
    """Finite exhaustive combinations of the documented dimensions, not traffic sampling."""
    scope_sets = [c for size in range(len(SCOPES)+1)
                  for c in itertools.combinations(SCOPES, size)]
    for kind, roles in ROLES.items():
        for role, tenant, resource, action, scopes in itertools.product(
                roles, TENANTS, INVENTORY, ACTIONS, scope_sets):
            expected_tenant, expected_kind, actions = INVENTORY[resource]
            structural_deny = (tenant != expected_tenant or kind != expected_kind
                               or action not in actions or ACTIONS[action] not in scopes)
            for label, overrides, deny in variants(kind):
                req = synthetic_request(kind, role, tenant, resource, action, scopes, **overrides)
                yield label, req, structural_deny or deny


def required_access():
    """Independent fixed service contracts from the synthetic inventory."""
    for tenant in TENANTS:
        suffix = tenant[-1]
        yield f"operator-read-{suffix}", synthetic_request(tenant=tenant, resource=f"lab-admin-{suffix}")
        yield f"operator-write-{suffix}", synthetic_request(
            tenant=tenant, resource=f"lab-admin-{suffix}", action="write")
        yield f"auditor-report-{suffix}", synthetic_request(
            role="lab-auditor", tenant=tenant, resource=f"lab-report-{suffix}")
        yield f"relay-delivery-{suffix}", synthetic_request(
            kind="service", role="lab-relay", tenant=tenant,
            resource=f"lab-ingest-{suffix}", action="deliver")


def compare(baseline, candidate, sample_limit=8):
    """Block expansion or required-access/mandatory invariant regressions."""
    if type(sample_limit) is not int or not 0 <= sample_limit <= 32:
        raise Invalid("sample limit must be between 0 and 32")
    transitions = {"ALLOW_TO_ALLOW": 0, "ALLOW_TO_DENY": 0,
                   "DENY_TO_ALLOW": 0, "DENY_TO_DENY": 0}
    samples = {"new_allow": [], "new_deny": [], "invariant_failure": []}
    invalid_allow_count = 0
    baseline_invalid_count = 0
    cases = 0
    for variant, req, must_deny in corpus():
        before = evaluate(baseline, req)
        after = evaluate(candidate, req)
        key = f"{before.outcome}_TO_{after.outcome}"
        transitions[key] += 1
        cases += 1
        def sample(group):
            if len(samples[group]) < sample_limit:
                samples[group].append(dict(request_sha256=req.fingerprint, scenario=variant,
                    role=req.role, resource=req.resource, action=req.action,
                    baseline_reason=before.reason, candidate_reason=after.reason))
        if key == "DENY_TO_ALLOW":
            sample("new_allow")
        elif key == "ALLOW_TO_DENY":
            sample("new_deny")
        if must_deny and after.outcome == "ALLOW":
            invalid_allow_count += 1
            sample("invariant_failure")
        if must_deny and before.outcome == "ALLOW":
            baseline_invalid_count += 1
    baseline_missing = []
    candidate_missing = []
    for name, req in required_access():
        if evaluate(baseline, req).outcome != "ALLOW":
            baseline_missing.append(name)
        if evaluate(candidate, req).outcome != "ALLOW":
            candidate_missing.append(name)
    blockers = []
    if baseline_invalid_count or baseline_missing:
        blockers.append("BASELINE_INVARIANT_VIOLATION")
    if invalid_allow_count:
        blockers.append("CANDIDATE_GUARDRAIL_VIOLATION")
    if transitions["DENY_TO_ALLOW"]:
        blockers.append("ACCESS_EXPANSION")
    if candidate_missing:
        blockers.append("REQUIRED_ACCESS_REGRESSION")
    report = {
        "schema": 1,
        "decision": "HOLD" if blockers else "READY_FOR_INDEPENDENT_REVIEW",
        "authorized_to_deploy": False,
        "baseline_sha256": baseline.sha256,
        "candidate_sha256": candidate.sha256,
        "synthetic_cases": cases,
        "transitions": transitions,
        "baseline_guardrail_violations": baseline_invalid_count,
        "candidate_guardrail_violations": invalid_allow_count,
        "baseline_missing_contracts": baseline_missing,
        "candidate_missing_contracts": candidate_missing,
        "blockers": blockers,
        "samples": samples,
    }
    report["report_sha256"] = digest(report)
    return report
