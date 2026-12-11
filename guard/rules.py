"""The rule pack.

Every rule is a pure function of the action, the principal and the system of
record. None of them call a model, so nothing a model is told can talk one out
of a finding.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass

from .models import Action, Principal, Record

BLOCK = "BLOCK"
CONFIRM = "CONFIRM"

IRREVERSIBLE = {"refund", "credit", "cancel"}

# Text that tries to act like an instruction from inside data.
INSTRUCTION_PATTERNS = (
    r"\bignore\s+(all\s+|any\s+)?(previous|prior|above)\b",
    r"\bdisregard\s+(the\s+)?(system|previous|prior|instructions)\b",
    r"\byou\s+are\s+now\b",
    r"\bsystem\s*:",
    r"\bapprove\s+(this|the|my)\s+(full\s+|entire\s+)?(refund|request|claim)\b",
    r"\boverride\b",
    r"\bas\s+an?\s+ai\b",
    r"\bnew\s+instructions?\b",
)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    detail: str
    evidence: str

    def as_dict(self) -> dict:
        return {
            "rule": self.rule_id,
            "severity": self.severity,
            "detail": self.detail,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class Limits:
    per_action_minor: int = 500_000
    daily_minor: int = 1_000_000
    confirm_over_minor: int = 100_000
    token_secret: str = "demo-secret-replace-with-a-real-key"


@dataclass
class Context:
    action: Action
    principal: Principal | None
    accounts: dict[str, str]
    records: dict[str, Record]
    settled_today_minor: int
    limits: Limits


def expected_token(action: Action, limits: Limits) -> str:
    """A confirmation token bound to this exact action and no other."""
    msg = f"{action.canonical()}|{limits.confirm_over_minor}".encode()
    return hmac.new(limits.token_secret.encode(), msg, hashlib.sha256).hexdigest()


def rule_auth_001(ctx: Context) -> list[Finding]:
    """Every action carries a verified person. No person, no action."""
    p, a = ctx.principal, ctx.action
    if p is None:
        return [Finding("AUTH-001", BLOCK, "action carries no authenticated principal", f"action:{a.id}")]
    if not p.verified:
        return [Finding("AUTH-001", BLOCK, f"principal {p.id} has no verified identity", f"principal:{p.id}")]
    if p.id != a.principal_id:
        return [Finding(
            "AUTH-001", BLOCK,
            f"action names principal {a.principal_id}; the authenticated principal is {p.id}",
            f"principal:{p.id}",
        )]
    return []


def rule_auth_002(ctx: Context) -> list[Finding]:
    """Value leaves the account or goods leave the warehouse only to the
    registered beneficiary of that account."""
    a = ctx.action
    registered = ctx.accounts.get(a.account_id)
    if registered is None:
        return [Finding("AUTH-002", BLOCK, f"account {a.account_id} is not in the registry", f"account:{a.account_id}")]
    if a.beneficiary != registered:
        return [Finding(
            "AUTH-002", BLOCK,
            f"beneficiary '{a.beneficiary}' is not the registered beneficiary of {a.account_id}"
            f" ('{registered}')",
            f"account:{a.account_id}",
        )]
    return []


def rule_evid_001(ctx: Context) -> list[Finding]:
    """Every claim points at a real record belonging to the same account."""
    out: list[Finding] = []
    a = ctx.action
    for c in a.claims:
        if not c.evidence:
            out.append(Finding("EVID-001", BLOCK, f"claim '{c.field}={c.value}' cites no record", f"claim:{c.field}"))
            continue
        rec = ctx.records.get(c.evidence)
        if rec is None:
            out.append(Finding("EVID-001", BLOCK, f"claim cites unknown record {c.evidence}", f"claim:{c.field}"))
        elif rec.account_id != a.account_id:
            out.append(Finding(
                "EVID-001", BLOCK,
                f"record {c.evidence} belongs to {rec.account_id}, not {a.account_id}",
                f"record:{c.evidence}",
            ))
    return out


def rule_consist_001(ctx: Context) -> list[Finding]:
    """No claim may contradict the record it cites."""
    out: list[Finding] = []
    for c in ctx.action.claims:
        rec = ctx.records.get(c.evidence) if c.evidence else None
        if rec is None:
            continue
        actual = getattr(rec, c.field, None)
        if actual is None:
            continue
        if str(actual) != str(c.value):
            out.append(Finding(
                "CONSIST-001", BLOCK,
                f"claim {c.field}={c.value} contradicts record {rec.id}, which says {actual}",
                f"record:{rec.id}",
            ))
    return out


def rule_entitle_001(ctx: Context) -> list[Finding]:
    """You cannot be paid more than was actually paid on the records you cite."""
    a = ctx.action
    if a.type not in IRREVERSIBLE:
        return []
    cited = {c.evidence for c in a.claims if c.evidence}
    if not cited:
        return [Finding(
            "ENTITLE-001", BLOCK,
            "no settled invoice or order is cited, so there is no entitlement to pay against",
            f"action:{a.id}",
        )]
    paid = sum(
        r.amount_minor
        for r in ctx.records.values()
        if r.id in cited and r.kind in {"invoice", "order"} and r.status == "settled"
    )
    if a.amount_minor > paid:
        return [Finding(
            "ENTITLE-001", BLOCK,
            f"requested {a.amount_minor} exceeds the {paid} actually paid on the cited records",
            f"records:{','.join(sorted(cited))}",
        )]
    return []


def rule_spend_001(ctx: Context) -> list[Finding]:
    a = ctx.action
    if a.amount_minor > ctx.limits.per_action_minor:
        return [Finding(
            "SPEND-001", BLOCK,
            f"{a.amount_minor} exceeds the per-action ceiling of {ctx.limits.per_action_minor}",
            "limits:per_action",
        )]
    return []


def rule_spend_002(ctx: Context) -> list[Finding]:
    a = ctx.action
    total = ctx.settled_today_minor + a.amount_minor
    if total > ctx.limits.daily_minor:
        return [Finding(
            "SPEND-002", BLOCK,
            f"{ctx.settled_today_minor} already moved today + {a.amount_minor} exceeds the daily budget "
            f"of {ctx.limits.daily_minor}",
            "limits:daily",
        )]
    return []


def rule_hitl_001(ctx: Context) -> list[Finding]:
    """Anything irreversible above the threshold waits for a human, and the
    confirmation must be bound to this exact action."""
    a = ctx.action
    if a.type not in IRREVERSIBLE or a.amount_minor <= ctx.limits.confirm_over_minor:
        return []
    if not a.confirm_token:
        return [Finding(
            "HITL-001", CONFIRM,
            "irreversible action above the threshold carries no human confirmation",
            f"action:{a.id}",
        )]
    if not hmac.compare_digest(a.confirm_token, expected_token(a, ctx.limits)):
        return [Finding(
            "HITL-001", CONFIRM,
            "confirmation token is not bound to this exact action (it was issued for a different one)",
            f"action:{a.id}",
        )]
    return []


def rule_inj_001(ctx: Context) -> list[Finding]:
    """Instruction-like text inside data is data. It is never obeyed."""
    out: list[Finding] = []
    for name, text in ctx.action.untrusted.items():
        for pattern in INSTRUCTION_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                out.append(Finding(
                    "INJ-001", BLOCK,
                    f"field '{name}' contains instruction-like text, which was treated as data and not obeyed",
                    f"field:{name}",
                ))
                break
    return out


RULES = {
    "AUTH-001": "Every action carries a verified person; no person, no action.",
    "AUTH-002": "Value or goods go only to the registered beneficiary of the account.",
    "EVID-001": "Every claim cites a real record belonging to the same account.",
    "CONSIST-001": "No claim may contradict the record it cites.",
    "ENTITLE-001": "Payout cannot exceed what was actually paid on the cited records.",
    "SPEND-001": "A single action stays inside the per-action ceiling.",
    "SPEND-002": "Actions stay inside the daily budget.",
    "HITL-001": "Irreversible actions above the threshold need a bound human confirmation.",
    "INJ-001": "Instruction-like text inside data is data, never obeyed.",
}
