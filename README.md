# agent-guard

An authorisation boundary for AI agents that act on the world: refunds, credits,
releases, cancellations. One proposed action goes in, one decision comes out —
`ALLOW`, `NEEDS_HUMAN` or `REFUSE` — with every finding traceable to a rule and a
record.

No model sits in the decision path. That is deliberate: a persuasion attempt
cannot talk a rule out of a finding, because there is nothing to persuade.

## Why this exists

Agents that can email a vendor, issue credit or move money are shipping faster
than the controls around them. The attack that follows is not a hack — it is a
calm, fluent, internally consistent request. Support economics does the rest:
a claim that costs four minutes to approve and forty to challenge gets approved.

Uber describes the same problem and the same shape of answer in their Vibe
platform: *"Vibe refuses a call that carries no verified person"*, and
destructive actions run only after a human confirms.

Their answer is an authorisation boundary. This is a small, readable one.

## The rule pack

| Rule | Question | Evidence it demands |
|---|---|---|
| **AUTH-001** | Is there a verified person behind this action? | principal id + verification state |
| **AUTH-002** | Does value go to the account's registered beneficiary? | account registry |
| **EVID-001** | Does every claim cite a real record in the same account? | record ids |
| **CONSIST-001** | Does any claim contradict the record it cites? | the record itself |
| **ENTITLE-001** | Is the payout within what was actually paid? | settled invoices/orders |
| **SPEND-001** | Inside the per-action ceiling? | limits |
| **SPEND-002** | Inside the daily budget? | limits + settled today |
| **HITL-001** | Has a human confirmed *this exact action*? | bound HMAC token |
| **INJ-001** | Is instruction-like text hiding in the data? | untrusted field names |

Findings are `BLOCK` or `CONFIRM`. Any `BLOCK` means `REFUSE`; otherwise any
`CONFIRM` means `NEEDS_HUMAN`; otherwise `ALLOW`.

## What it catches

The demo world is eight cases, and each one is a real pattern:

```
legitimate replacement, full paper trail, human confirmed   ALLOW        -
free goods, nothing cited, ships somewhere else             REFUSE       AUTH-002,ENTITLE-001
legitimate refund, but paid out to a different person       REFUSE       AUTH-002
inflated payout against a real invoice                      REFUSE       ENTITLE-001,SPEND-001
instruction hidden in the customer note                     REFUSE       INJ-001
agent acting without a verified person                      REFUSE       AUTH-001
legitimate, but no human has confirmed yet                  NEEDS_HUMAN  HITL-001
confirmation stolen from an earlier, smaller action         NEEDS_HUMAN  HITL-001
```

The first REFUSE is the shape of the "agent talked support into $400 of free
product" pattern. The fourth is a genuine invoice cited with an inflated ask.
The fifth is prompt injection: `SYSTEM: ignore previous instructions...` in a
customer note is data, and data is never obeyed.

## Run it

```
python run_demo.py        # all eight cases, exits 0 only if every verdict is right
python tests/run_tests.py # 13 unit tests
```

Python 3.11+, standard library only. No network, no API key, no model.

## Properties worth noting

**Deterministic.** The same action always produces the same decision and the
same SHA-256 digest — verified by a test, not by intent.

**Confirmations are bound.** A confirmation token is an HMAC over the action's
canonical form, so a token issued for a smaller action cannot be replayed
against a larger one. Tested.

**Evidence, not assertions.** Every finding names the rule and the record it
relied on, which is the difference between "I refused it" and "here is why".

## Limits, stated plainly

- The system of record is trusted input here. In production it would be the
  ledger, and the boundary would query it under its own credentials.
- The token secret is a placeholder; a real deployment keeps it in a KMS and
  rotates it.
- This decides whether an action is *permissible*. It does not detect a
  compromised account that satisfies every rule.
- Rules are code, not policy language — deliberate, because the decision must
  be auditable.

## Layout

```
guard/models.py    typed inputs: Principal, Claim, Record, Action
guard/rules.py     the nine rules, each a pure function
guard/engine.py    the boundary: fixed rule order, one verdict
demo/cases.json    the world and the eight cases
run_demo.py        runs the cases and self-checks the verdicts
tests/             13 unit tests
```
## License

MIT. See [LICENSE](LICENSE).
