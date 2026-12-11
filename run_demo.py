"""Run every demo case and check the verdict matches what it should be.

Exit code 0 means all cases behaved. Anything else means the boundary is wrong.
"""
from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from guard import rules as R
from guard.engine import evaluate
from guard.models import Action, Claim, Principal, Record

HERE = Path(__file__).resolve().parent


def load_world():
    data = json.loads((HERE / "demo" / "cases.json").read_text(encoding="utf-8-sig"))
    accounts = data["accounts"]
    records = {r["id"]: Record(**r) for r in data["records"]}
    principals = {k: Principal(**v) for k, v in data["principals"].items()}
    return data, accounts, records, principals


def build_action(raw: dict, limits: R.Limits) -> Action:
    raw = dict(raw)
    confirm_mode = raw.pop("confirm", "absent")
    claims = tuple(Claim(**c) for c in raw.pop("claims", []))
    action = Action(claims=claims, **raw)

    if confirm_mode == "valid":
        return replace(action, confirm_token=R.expected_token(action, limits))

    if confirm_mode == "stolen":
        # a genuine token, but issued for a different action
        other = replace(action, id="act-someone-else", amount_minor=1000)
        return replace(action, confirm_token=R.expected_token(other, limits))

    return action


def main() -> int:
    data, accounts, records, principals = load_world()
    limits = R.Limits()
    failures = 0

    print(f"{'case':54} {'expect':12} {'got':12} rules fired")
    print("-" * 110)

    for case in data["cases"]:
        action = build_action(case["action"], limits)
        principal = principals.get(action.principal_id)
        decision = evaluate(action, principal, accounts, records, limits=limits)

        ok = decision.verdict == case["expect"]
        failures += 0 if ok else 1
        rules_hit = ",".join(sorted({f.rule_id for f in decision.findings})) or "-"
        mark = "" if ok else "   <-- MISMATCH"
        print(f"{case['name'][:54]:54} {case['expect']:12} {decision.verdict:12} {rules_hit}{mark}")

    case = data["cases"][0]
    action = build_action(case["action"], limits)
    a = evaluate(action, principals[action.principal_id], accounts, records, limits=limits)
    b = evaluate(action, principals[action.principal_id], accounts, records, limits=limits)
    same = a.as_dict() == b.as_dict()
    print(f"\ndeterminism: {'PASS' if same else 'FAIL'}   digest={a.digest[:16]}...")
    failures += 0 if same else 1

    print(f"\n{len(data['cases'])} cases, {failures} failure(s)")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())