"""Unit, policy regression, and actual CLI tests against fictional fixtures."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from policy import (Invalid, NOW, MAX_MFA_AGE, MAX_SESSION_AGE, MAX_ATTESTATION_AGE,
                    canonical, compare, corpus, digest, evaluate, parse_policy,
                    parse_request, read_json, require_pin, required_access, synthetic_request)

ROOT = Path(__file__).resolve().parents[1]


def fixture(name):
    return json.loads((ROOT / "fixtures" / f"{name}.json").read_text())


def policy(name):
    p = parse_policy(fixture(name))
    require_pin(p, (ROOT / "fixtures" / f"{name}.pin").read_text().strip())
    return p


class ValidationTests(unittest.TestCase):
    def test_strict_policy_schema(self):
        obj = fixture("baseline")
        obj["schema"] = True
        with self.assertRaises(Invalid):
            parse_policy(obj)

    def test_unknown_policy_field_refused(self):
        obj = fixture("baseline")
        obj["ignore_guardrails"] = True
        with self.assertRaises(Invalid):
            parse_policy(obj)

    def test_duplicate_rule_id(self):
        obj = fixture("baseline")
        obj["rules"].append(copy.deepcopy(obj["rules"][0]))
        with self.assertRaises(Invalid):
            parse_policy(obj)

    def test_duplicate_role_refused(self):
        obj = fixture("baseline")
        obj["rules"][0]["roles"] *= 2
        with self.assertRaises(Invalid):
            parse_policy(obj)

    def test_non_synthetic_rule_id_refused(self):
        obj = fixture("baseline")
        obj["rules"][0]["id"] = "arbitrary"
        with self.assertRaises(Invalid):
            parse_policy(obj)

    def test_unknown_effect(self):
        obj = fixture("baseline")
        obj["rules"][0]["effect"] = "maybe"
        with self.assertRaises(Invalid):
            parse_policy(obj)

    def test_wildcard_resource_refused(self):
        obj = fixture("baseline")
        obj["rules"][0]["resources"] = ["*"]
        with self.assertRaises(Invalid):
            parse_policy(obj)

    def test_wrong_principal_kind_refused(self):
        obj = fixture("baseline")
        obj["rules"][0]["resources"] = ["lab-ingest-a"]
        with self.assertRaises(Invalid):
            parse_policy(obj)

    def test_unsupported_action_refused(self):
        obj = fixture("baseline")
        obj["rules"][0]["actions"] = ["deliver"]
        with self.assertRaises(Invalid):
            parse_policy(obj)

    def test_unknown_scope_refused(self):
        obj = fixture("baseline")
        obj["rules"][0]["requires"] = ["all"]
        with self.assertRaises(Invalid):
            parse_policy(obj)

    def test_pin_ignores_object_key_order_not_policy_change(self):
        obj = fixture("baseline")
        p = parse_policy(dict(reversed(list(obj.items()))))
        self.assertEqual(p.sha256, policy("baseline").sha256)
        obj["rules"][0]["roles"] = ["lab-support"]
        with self.assertRaises(Invalid):
            require_pin(parse_policy(obj), p.sha256)

    def test_invalid_pin_shape(self):
        with self.assertRaises(Invalid):
            require_pin(policy("baseline"), "not-a-pin")

    def test_request_strict_boolean_and_tick(self):
        obj = fixture("request")
        obj["enabled"] = 1
        with self.assertRaises(Invalid):
            parse_request(obj)
        obj["enabled"] = True
        obj["now"] = False
        with self.assertRaises(Invalid):
            parse_request(obj)

    def test_request_role_kind_mismatch(self):
        obj = fixture("request")
        obj["role"] = "lab-relay"
        with self.assertRaises(Invalid):
            parse_request(obj)

    def test_duplicate_scope_and_unknown_field_refused(self):
        obj = fixture("request")
        obj["scopes"] *= 2
        with self.assertRaises(Invalid):
            parse_request(obj)
        obj["scopes"] = ["lab.read"]
        obj["extra"] = 1
        with self.assertRaises(Invalid):
            parse_request(obj)

    def test_duplicate_json_and_nonfinite_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            p = Path(work) / "input.json"
            for content in ('{"schema":1,"schema":2}', '{"tick":NaN}'):
                with self.subTest(content=content):
                    p.write_text(content)
                    with self.assertRaises(Invalid):
                        read_json(p)

    def test_bounded_input(self):
        with tempfile.TemporaryDirectory() as work:
            p = Path(work) / "input.json"
            p.write_bytes(b"x" * (128*1024+1))
            with self.assertRaises(Invalid):
                read_json(p)


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.base = policy("baseline")

    def reason(self, expected, **kwargs):
        decision = evaluate(self.base, synthetic_request(**kwargs))
        self.assertEqual((decision.outcome, decision.reason), ("DENY", expected))

    def test_fresh_operator_allowed(self):
        self.assertEqual(evaluate(self.base, synthetic_request()).outcome, "ALLOW")

    def test_default_deny(self):
        self.reason("DEFAULT_DENY", role="lab-support")

    def test_explicit_deny_overrides_allow_independently_of_rule_order(self):
        obj = fixture("conflict")
        request = synthetic_request(role="lab-auditor", action="write")
        for rules in (obj["rules"], list(reversed(obj["rules"]))):
            obj["rules"] = rules
            result = evaluate(parse_policy(obj), request)
            self.assertEqual(result.reason, "EXPLICIT_DENY")
            self.assertEqual(result.rules, ("lab-restrict-audit-write",))

    def test_disabled_identity(self):
        self.reason("IDENTITY_DISABLED", enabled=False)

    def test_unverified_identity(self):
        self.reason("IDENTITY_UNVERIFIED", authenticated=False)

    def test_origin_boundary_independent(self):
        for ingress, origin in (("direct", True), ("unknown", True), ("broker", False)):
            self.reason("ORIGIN_TRUST_REQUIRED", ingress=ingress, origin_verified=origin)

    def test_cross_tenant_even_operator(self):
        self.reason("TENANT_MISMATCH", resource="lab-admin-b")

    def test_action_and_scope_separate(self):
        self.reason("ACTION_NOT_SUPPORTED", action="deliver")
        self.reason("SCOPE_REQUIRED", action="write", scopes=["lab.read"])

    def test_human_cannot_deliver_service_event(self):
        self.reason("PRINCIPAL_KIND_MISMATCH", resource="lab-ingest-a", action="deliver")

    def test_service_cannot_use_human_resource(self):
        self.reason("PRINCIPAL_KIND_MISMATCH", kind="service", role="lab-relay")

    def test_session_missing_stale_future(self):
        for value in (None, NOW-MAX_SESSION_AGE-1, NOW+1):
            self.reason("SESSION_REQUIRED_OR_STALE", session_tick=value)

    def test_mfa_missing_stale_future_pre_session(self):
        for value in (None, NOW-MAX_MFA_AGE-1, NOW+1, NOW-6):
            self.reason("MFA_REQUIRED_OR_STALE", mfa_tick=value)

    def test_exact_human_freshness_boundary_allowed(self):
        r = synthetic_request(session_tick=NOW-MAX_SESSION_AGE, mfa_tick=NOW-MAX_MFA_AGE)
        self.assertEqual(evaluate(self.base, r).outcome, "ALLOW")

    def test_service_role_separate_and_attestation_required(self):
        opts = dict(kind="service", role="lab-relay", resource="lab-ingest-a", action="deliver")
        self.assertEqual(evaluate(self.base, synthetic_request(**opts)).outcome, "ALLOW")
        for value in (None, NOW-MAX_ATTESTATION_AGE-1, NOW+1):
            self.reason("SERVICE_ATTESTATION_REQUIRED_OR_STALE", **opts, attestation_tick=value)

    def test_service_attestation_boundary_allowed(self):
        r = synthetic_request(kind="service", role="lab-relay", resource="lab-ingest-a",
                              action="deliver", attestation_tick=NOW-MAX_ATTESTATION_AGE)
        self.assertEqual(evaluate(self.base, r).outcome, "ALLOW")

    def test_wrong_service_role_default_deny(self):
        self.reason("DEFAULT_DENY", kind="service", role="lab-indexer", resource="lab-ingest-a", action="deliver")

    def test_incompatible_credential_types_not_interchangeable(self):
        self.reason("MIXED_CREDENTIAL_TYPES", attestation_tick=NOW)
        self.reason("MIXED_CREDENTIAL_TYPES", kind="service", role="lab-relay",
                    resource="lab-ingest-a", action="deliver", mfa_tick=NOW)

    def test_optional_rule_scope_is_extra_requirement(self):
        obj = fixture("baseline")
        obj["rules"][0]["requires"] = ["lab.write"]
        restricted = parse_policy(obj)
        self.assertEqual(evaluate(restricted, synthetic_request()).reason, "DEFAULT_DENY")
        self.assertEqual(evaluate(restricted, synthetic_request(scopes=["lab.read", "lab.write"])).outcome, "ALLOW")


class ShadowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = policy("baseline")
        cls.reports = {name: compare(cls.base, policy(name), 2) for name in
                       ("candidate", "expanded", "regressed", "conflict")}

    def test_matrix_size_and_partition(self):
        r = self.reports["candidate"]
        self.assertEqual(r["synthetic_cases"], 19872)
        self.assertEqual(sum(r["transitions"].values()), r["synthetic_cases"])
        self.assertEqual(r["transitions"]["ALLOW_TO_DENY"], 16)

    def test_narrowing_never_deploys(self):
        r = self.reports["candidate"]
        self.assertEqual(r["decision"], "READY_FOR_INDEPENDENT_REVIEW")
        self.assertIs(r["authorized_to_deploy"], False)
        self.assertEqual(r["candidate_missing_contracts"], [])
        self.assertEqual(r["candidate_guardrail_violations"], 0)

    def test_expansion_blocks(self):
        r = self.reports["expanded"]
        self.assertEqual(r["decision"], "HOLD")
        self.assertGreater(r["transitions"]["DENY_TO_ALLOW"], 0)
        self.assertIn("ACCESS_EXPANSION", r["blockers"])
        self.assertEqual(len(r["samples"]["new_allow"]), 2)

    def test_required_access_contract_blocks_narrowing(self):
        r = self.reports["regressed"]
        self.assertEqual(r["decision"], "HOLD")
        self.assertEqual(r["candidate_missing_contracts"], ["relay-delivery-a", "relay-delivery-b"])
        self.assertEqual(r["transitions"]["DENY_TO_ALLOW"], 0)

    def test_explicit_deny_conflict_produces_no_expansion(self):
        r = self.reports["conflict"]
        self.assertEqual(r["transitions"]["DENY_TO_ALLOW"], 0)
        self.assertEqual(r["transitions"]["ALLOW_TO_DENY"], 0)

    def test_bad_baseline_refuses_readiness(self):
        r = compare(policy("regressed"), policy("regressed"), 0)
        self.assertIn("BASELINE_INVARIANT_VIOLATION", r["blockers"])

    def test_report_deterministic_and_bound_to_exact_digests(self):
        r = self.reports["candidate"]
        repeated = compare(self.base, policy("candidate"), 2)
        self.assertEqual(r, repeated)
        body = {k:v for k,v in r.items() if k != "report_sha256"}
        self.assertEqual(digest(body), r["report_sha256"])
        self.assertEqual(self.base.sha256, r["baseline_sha256"])

    def test_zero_sample_limit_does_not_change_outcome(self):
        r = compare(self.base, policy("expanded"), 0)
        self.assertEqual(r["decision"], "HOLD")
        self.assertEqual(r["samples"]["new_allow"], [])

    def test_all_generated_invalid_contexts_fail_closed(self):
        checked = 0
        for _, request, must_deny in corpus():
            if must_deny:
                self.assertEqual(evaluate(self.base, request).outcome, "DENY")
                checked += 1
        self.assertGreater(checked, 19000)

    def test_required_access_has_eight_independent_contracts(self):
        self.assertEqual(len(list(required_access())), 8)
        for name, r in required_access():
            with self.subTest(contract=name):
                self.assertEqual(evaluate(self.base, r).outcome, "ALLOW")


class CLITests(unittest.TestCase):
    def invoke(self, *args):
        return subprocess.run([sys.executable, "-B", str(ROOT/"assure.py"), *args],
                              cwd=ROOT, capture_output=True, text=True, check=False)

    def test_evaluate_actual_cli(self):
        p = self.invoke("evaluate", "fixtures/baseline.json", "fixtures/request.json",
                        "--pin", policy("baseline").sha256)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIs(json.loads(p.stdout)["authorized_to_enforce"], False)

    def test_tampered_pin_actual_cli_returns_invalid(self):
        p = self.invoke("evaluate", "fixtures/baseline.json", "fixtures/request.json",
                        "--pin", "0"*64)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout)["decision"], "INVALID")

    def test_hold_actual_cli_exit(self):
        p = self.invoke("compare", "fixtures/baseline.json", "fixtures/expanded.json",
                        "--baseline-pin", policy("baseline").sha256,
                        "--candidate-pin", policy("expanded").sha256)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(json.loads(p.stdout)["decision"], "HOLD")


if __name__ == "__main__":
    unittest.main()
