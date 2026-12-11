"""Typed inputs for the authorisation boundary.

No model, no network, no IO. The same action must always produce the same
decision -- that is the property the whole thing exists for.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Principal:
    id: str
    verified: bool
    kind: str = "human"                 # "human" | "agent"
    on_behalf_of: str | None = None


@dataclass(frozen=True)
class Claim:
    field: str
    value: str
    evidence: str | None = None         # id of a record in the system of record


@dataclass(frozen=True)
class Record:
    id: str
    kind: str                           # invoice | order | shipment | refund
    account_id: str
    amount_minor: int = 0
    currency: str = "INR"
    beneficiary: str | None = None
    status: str = "settled"


@dataclass(frozen=True)
class Action:
    id: str
    type: str                           # refund | replacement | credit | cancel
    principal_id: str
    account_id: str
    amount_minor: int
    currency: str
    beneficiary: str
    claims: tuple[Claim, ...] = ()
    confirm_token: str | None = None
    untrusted: dict[str, str] = field(default_factory=dict)

    def canonical(self) -> str:
        body = {
            "id": self.id,
            "type": self.type,
            "principal_id": self.principal_id,
            "account_id": self.account_id,
            "amount_minor": self.amount_minor,
            "currency": self.currency,
            "beneficiary": self.beneficiary,
            "claims": [
                {"field": c.field, "value": c.value, "evidence": c.evidence}
                for c in self.claims
            ],
            "untrusted": dict(sorted(self.untrusted.items())),
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":"))

    def digest(self) -> str:
        return hashlib.sha256(self.canonical().encode()).hexdigest()
