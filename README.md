# MFA failure budgets and escrowed recovery

A deterministic risk re-reviewer for multi-factor authentication. It replays a
synthetic stream of verification events and explains, per challenge, whether
the attempt may continue or must cool down — with the counts, trigger ticks and
ticket-consumption evidence behind every answer.

No wall clock, no RNG, no network. Same input always produces byte-identical
output, and any historical tick can be recomputed.

```
python -B mfa_rereview.py scenarios/05-migration-freeze.json
python -B mfa_rereview.py scenarios/01-single-account.json --walk
python -B mfa_rereview.py scenarios/03-ticket-race.json --format json --check-snapshot 12
```

## The model

Two independent failure counters per account, each a **fixed half-open
interval** supplied by the input:

| counter | scope | limit means |
|---|---|---|
| account window `[start, end)` | the account | strong freeze |
| account-device window `[start, end)` | one (account, device) pair | device-side wait |

A failure at tick `T` is counted by a window iff `start <= T < end`. A failure
exactly at `end` is **out of window** for that window. The windows are
independent: one failure can count in the account window and not the device
window. Because the interval is fixed rather than sliding, an attempt at or
after `end` sees a reset budget.

### Why a verification continues or cools down

* account count `>= limit` → **strong freeze**. Sticky: only a manual unfreeze
  event clears it. A recovery ticket is explicitly refused.
* device count `>= limit` → **device-side wait**. Lifted by exactly one
  recovery-ticket consumption, or by the device window reaching `end`.

A challenge is `allow` only when neither applies. Each verdict carries the
counts, the window bounds, the trigger tick, the triggering count and the action
that would clear it.

### Success

A success clears **duplicate records of the same challenge** and nothing else.
Repeated failure records for one challenge collapse to the earliest; repeated
success records for the challenge are dropped. Other challenges' failures are
untouched. A freeze that already fired is state, not a record, so a success can
never un-freeze an account.

### Device migration

A move re-points the account at another device. The account window and its
counted failures are neither copied nor reset. The old device window is retained
verbatim, so moving back restores its original count. The new device starts
with an empty account-device window. A move therefore never escapes a strong
freeze, but does reset the device-side counter.

### Recovery tickets

A ticket is bound to `{account, flow, expires_t, factors}`. It lifts one device
wait, once. It is rejected when:

| code | meaning |
|---|---|
| `unknown_ticket` | never issued, or issued later in the stream |
| `ticket_binding_mismatch` | wrong account, or a flow mismatch |
| `ticket_revoked` | revoked before the rescue |
| `ticket_already_consumed` | single-use already spent |
| `ticket_expired` | `rescue_tick >= expires_t` (half-open, same rule) |
| `ticket_factors_incomplete` | required factor missing, or a ticket factor not presented |
| `account_strong_frozen` | account freeze is strong; needs a human |
| `device_wait_not_active` | nothing to lift |
| `device_not_current` | rescue names a device the account already left |

### Same-tick ordering

Mutating events at one tick are applied in an explicit rank order, with event id
as the tie-breaker, then challenges are evaluated last:

```
revoke(0) -> ticket(1) -> rescue(2) -> move(3) -> failure(4) -> success(5)
-> unfreeze(6) -> challenge(7)
```

This preserves the mandated relative order `revoke < rescue < failure <
success`. Two rescues racing for one wait on the same tick resolve by event id:
the first consumes, the second is rejected with `device_wait_not_active`. Two
tickets issued for the same wait do not race, they form custody: whichever
rescue runs first consumes its own ticket.

### History

Every effect is written to an ordered, digest-stamped log. `--check-snapshot T`
re-folds only that log (plus the declared window bounds) and asserts two things:

1. the visible state at `T` is reproduced exactly, and
2. every challenge at or before `T` gets the same verdict it originally got.

The replay path is written separately from the live engine on purpose, so a bug
cannot validate itself.

## Input

```json
{
  "schema": "mfa-rereview/1",
  "accounts": [
    {
      "id": "alice",
      "window": {"start": 0, "end": 10, "limit": 3},
      "initial_device": "dev-a",
      "required_factors": ["otp", "push"],
      "devices": [
        {"id": "dev-a", "window": {"start": 0, "end": 8, "limit": 2}}
      ]
    }
  ],
  "events": [
    {"id": 1, "t": 0, "type": "challenge", "account": "alice", "device": "dev-a", "challenge": "c1"},
    {"id": 2, "t": 1, "type": "failure",   "account": "alice", "device": "dev-a", "challenge": "c1"},
    {"id": 3, "t": 3, "type": "ticket",    "account": "alice", "ticket": "T1", "flow": 7,
     "expires_t": 12, "factors": ["otp", "push"]},
    {"id": 4, "t": 4, "type": "rescue",    "account": "alice", "device": "dev-a",
     "ticket": "T1", "factors": ["otp", "push"]}
  ]
}
```

Event types: `challenge`, `failure`, `success`, `move` (`from`/`to`), `ticket`,
`rescue`, `revoke`, `unfreeze` (`by`).

Opposite-order events at the same tick are handled by the rank table, so the
input may list them in any order.

Limits: **≤ 5 accounts**, **≤ 7 devices**, **≤ 24 events**.

Validation is strict: windows must satisfy `start < end` with `limit >= 1`,
ids must be unique, accounts and devices must be declared, ticket expiry must be
in the future. Anything else exits `2` with a message.

## Output

Text (default) or `--format json`. For every challenge:

* `outcome` — `allow` or `cooldown`
* `reasons` — why, with trigger tick, trigger count and clearing action
* `next_attempt_tick` — when the attempt becomes possible, or `null` when only
  a human can clear it
* `after_manual_unfreeze_tick` — the remaining wait once a human unfreezes
* `counts` — account and device counts against their limits and windows

Plus per-account state, per-ticket lifecycle, rejected events with reason codes,
`ticket_consumption_evidence`, the effect log, snapshot digests, and — for a
single-account scenario — a per-tick reference table (`--walk`).

Exit codes: `0` ok, `2` input error, `3` snapshot self-check failure.

## Tests

```
python -B tests/test_mfa_rereview.py          # 113 contract checks
python -B tests/test_props_mfa_rereview.py 500 20261202
```

The property suite builds random valid scenarios and asserts: input order never
changes the result, every snapshot replays, every verdict is reproducible, a
device count never exceeds its attempts, a consumed ticket was live and consumed
exactly once and lifted exactly one wait, and a strong freeze is only ever
cleared by a manual unfreeze.

Scenarios under `scenarios/` are the named reference cases:

| file | exercises |
|---|---|
| `01-single-account.json` | per-tick reference; success keeps counts |
| `02-window-boundary.json` | exactly-out-of-window on both windows |
| `03-ticket-race.json` | expiry, revoke, single use, factor binding |
| `04-same-tick-grab.json` | same-tick custody, revoke-before-rescue |
| `05-migration-freeze.json` | freeze survives a device move; old window retained |

`run_checks.cmd` runs all of it and fails loudly on the first broken check.

## Interpretation notes

The prompt left two points genuinely ambiguous; both are resolved conservatively
and documented here so the choices are reviewable rather than hidden.

**Window end.** Windows are read as *fixed* half-open intervals: an attempt at
tick `T >= end` sees a reset budget, and a failure exactly at `end` counts in
neither. This is the only reading under which "next attempt at the window end"
actually releases the attempt.

**Freeze stickiness.** A freeze is state, not a recomputed predicate. The
account freeze survives the window ageing out and survives a device move; only
a manual unfreeze clears it. The device wait, by contrast, is a cooling period
that ends with its window. This is why `05-migration-freeze.json` stays frozen
across the move while the device-side wait clears at the device window end.
