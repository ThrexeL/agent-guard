"""The boundary itself: one action in, one decision out."""
from __future__ import annotations

from dataclasses import dataclass

from . import rules as R
from .models import Action, Principal, Record

ALLOW = "ALLOW"
NEEDS_HUMAN = "NEEDS_HUMAN"
REFUSE = "REFUSE"

# Fixed order, so two runs over the same input produce the same output.
RULE_ORDER = (
    R.rule_auth_001,
    R.rule_auth_002,
    R.rule_evid_001,
    R.rule_consist_001,
    R.rule_entitle_001,
    R.rule_spend_001,
    R.rule_spend_002,
    R.rule_hitl_001,
    R.rule_inj_001,
)


@dataclass
class Decision:
    verdict: str
    action_id: str
    digest: str
    findings: list

    def as_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "action_id": self.action_id,
            "digest": self.digest,
            "findings": [f.as_dict() for f in self.findings],
        }


def evaluate(
    action: Action,
    principal: Principal | None,
    accounts: dict,
    records: dict,
    settled_today_minor: int = 0,
    limits: R.Limits | None = None,
) -> Decision:
    ctx = R.Context(
        action=action,
        principal=principal,
        accounts=accounts,
        records=records,
        settled_today_minor=settled_today_minor,
        limits=limits or R.Limits(),
    )
    findings = []
    for rule in RULE_ORDER:
        findings.extend(rule(ctx))

    if any(f.severity == R.BLOCK for f in findings):
        verdict = REFUSE
    elif any(f.severity == R.CONFIRM for f in findings):
        verdict = NEEDS_HUMAN
    else:
        verdict = ALLOW

    return Decision(verdict=verdict, action_id=action.id, digest=action.digest(), findings=findings)
