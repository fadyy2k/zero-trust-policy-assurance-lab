#!/usr/bin/env python3
"""Command-line entry points for the offline synthetic policy assurance lab."""
import argparse
from dataclasses import asdict
import json
import sys

from policy import Invalid, compare, evaluate, parse_policy, parse_request, read_json, require_pin


def load(path, pin):
    result = parse_policy(read_json(path))
    require_pin(result, pin)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    pin = sub.add_parser("pin", help="calculate a canonical synthetic policy digest")
    pin.add_argument("policy")
    inspect = sub.add_parser("evaluate")
    inspect.add_argument("policy")
    inspect.add_argument("request")
    inspect.add_argument("--pin", required=True)
    shadow = sub.add_parser("compare")
    shadow.add_argument("baseline")
    shadow.add_argument("candidate")
    shadow.add_argument("--baseline-pin", required=True)
    shadow.add_argument("--candidate-pin", required=True)
    shadow.add_argument("--sample-limit", type=int, default=8)
    args = parser.parse_args(argv)
    try:
        if args.action == "pin":
            print(parse_policy(read_json(args.policy)).sha256)
            return 0
        if args.action == "evaluate":
            obj = asdict(evaluate(load(args.policy, args.pin), parse_request(read_json(args.request))))
            obj["authorized_to_enforce"] = False
            print(json.dumps(obj, indent=2, sort_keys=True))
            return 0 if obj["outcome"] == "ALLOW" else 1
        result = compare(load(args.baseline, args.baseline_pin),
                         load(args.candidate, args.candidate_pin), args.sample_limit)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["decision"] == "READY_FOR_INDEPENDENT_REVIEW" else 1
    except Invalid as err:
        print(json.dumps({"decision": "INVALID", "reason": str(err), "authorized_to_deploy": False},
                         sort_keys=True))
        return 2


if __name__ == "__main__":
    sys.exit(main())
