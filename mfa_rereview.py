#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MFA risk re-reviewer: failure budgets and custody (escrow) recovery.

Replays a synthetic event stream (challenge / failure / success / device move /
revoke / ticket issue / rescue / manual unfreeze) and reports, for every
challenge, whether the verification may continue or must cool down, which
counters and trigger ticks produced that answer, when the next attempt is
possible, and how any recovery ticket was consumed.

Model
-----
Failure windows (two independent counters per account)
    * account window        -- fixed half-open interval [start, end)
    * account-device window -- fixed half-open interval, per (account, device)

    A failure at tick T is counted by a window iff start <= T < end.  A failure
    exactly at `end` is *out of window* for that window (the "exactly out of
    window" boundary).  The two windows are independent: the same failure may
    count in one and not in the other.  A window is fixed, not sliding: once an
    attempt reaches `end` the budget has reset to zero.

Freezes
    Freeze state is sticky, not a recomputed predicate.  Once the limit is
    crossed the freeze stays on until something explicitly lifts it, even if
    the window later ages out (a lapsed window reports count 0 but does not
    silently clear a freeze).
    * account count >= limit -> STRONG FREEZE
      Cleared only by a manual unfreeze event.  A recovery ticket cannot clear
      it ("account already hard frozen still needs a human unfreeze").
    * account-device count >= limit -> DEVICE WAIT
      Cleared by exactly one recovery ticket consumption, or by the device
      window ageing out at its `end` tick.

Recovery tickets
    Bound to {account, flow id, expiry tick, completed verification factors}.
    Single use: each ticket lifts one device wait, once.  Valid while
    rescue_tick < expires_t (same half-open convention, so rescue exactly at
    the expiry tick is rejected as expired).

Device migration
    Re-points the account at another device.  The account window (interval and
    counted failures) is neither copied nor reset.  The old device window is
    retained verbatim, so migrating back restores its original count.  A move
    therefore never escapes a strong freeze, but does start the new device with
    an empty account-device window.

Same-tick ordering
    Mutating events at one tick are applied in the explicit rank order
        revoke(0) -> ticket(1) -> rescue(2) -> move(3) -> failure(4)
        -> success(5) -> unfreeze(6)
    with event id as the tie-breaker, then challenges are evaluated (rank 7) so
    a challenge sees every same-tick mutation.  The mandated relative order
    revoke < rescue < failure < success is preserved.

Success
    A success clears *duplicate records of the same challenge* and nothing
    else.  If a challenge produced several failure records, a success on that
    challenge collapses them to the first one (a repeated record of one
    challenge is the same verification attempt, not extra risk).  Repeated
    success records for that challenge are dropped too.  It never touches
    another challenge's failures, never touches another window, and never
    clears a freeze that has already fired -- a freeze is sticky state, not a
    record.  That is why a success cannot rescue a frozen account.

History
    Every effect is mirrored to a flat, ordered effect log stamped with the
    evaluation clock.  `--check-snapshot` re-folds only that log (plus the
    declared window bounds) and asserts it reproduces the frozen visible state
    and the verdict given to each challenge at that tick.

Limits: <= 5 accounts, <= 7 devices, <= 24 events.

Exit codes: 0 ok, 2 input error, 3 self-check failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys

SCHEMA = "mfa-rereview/1"

MAX_ACCOUNTS = 5
MAX_DEVICES = 7
MAX_EVENTS = 24

# Same-tick application rank.  The mandated relative order
# revoke < rescue < failure < success is a prefix of this table.
TICK_RANK = {
    "revoke": 0,
    "ticket": 1,
    "rescue": 2,
    "move": 3,
    "failure": 4,
    "success": 5,
    "unfreeze": 6,
    "challenge": 7,   # query only, evaluated after all mutations
}

# ---------------------------------------------------------------------------
# verdict reasons and ticket statuses
# ---------------------------------------------------------------------------

R_STRONG_FREEZE = "account_strong_frozen"
R_DEVICE_WAIT = "device_wait"

TK_ISSUED = "issued"
TK_CONSUMED = "consumed"
TK_REVOKED = "revoked"

REJ_UNKNOWN_TICKET = "unknown_ticket"
REJ_BINDING = "ticket_binding_mismatch"
REJ_REVOKED = "ticket_revoked"
REJ_ALREADY_CONSUMED = "ticket_already_consumed"
REJ_EXPIRED = "ticket_expired"
REJ_FACTORS = "ticket_factors_incomplete"
REJ_STRONG_FREEZE = "account_strong_frozen"
REJ_NO_WAIT = "device_wait_not_active"
REJ_DEVICE = "device_not_current"
REJ_MOVE_SOURCE = "move_source_mismatch"
REJ_DUPLICATE_TICKET = "ticket_id_already_used"
REJ_NOT_FROZEN = "account_not_frozen"


class InputError(Exception):
    """Input violates the contract."""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def digest(obj):
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _field(obj, key, where):
    if not isinstance(obj, dict) or key not in obj:
        raise InputError("missing field %r at %s" % (key, where))
    return obj[key]


def _int_field(obj, key, where, minimum=None):
    value = _field(obj, key, where)
    if not _is_int(value):
        raise InputError("%r at %s must be an integer" % (key, where))
    if minimum is not None and value < minimum:
        raise InputError("%r at %s must be >= %d" % (key, where, minimum))
    return value


def _str_field(obj, key, where):
    value = _field(obj, key, where)
    if not isinstance(value, str) or not value:
        raise InputError("%r at %s must be a non-empty string" % (key, where))
    return value


def _list_field(obj, key, where, allow_empty=True):
    value = _field(obj, key, where)
    if not isinstance(value, list):
        raise InputError("%r at %s must be a list" % (key, where))
    if not allow_empty and not value:
        raise InputError("%r at %s must not be empty" % (key, where))
    return value


def _str_list(value, where):
    if not isinstance(value, list):
        raise InputError("%s must be a list of strings" % where)
    out = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise InputError("%s must contain non-empty strings" % where)
        if item in out:
            raise InputError("%s has duplicate factor %r" % (where, item))
        out.append(item)
    return out


def in_window(start, end, tick):
    """Half-open interval membership: start <= tick < end."""
    return start <= tick < end


# ---------------------------------------------------------------------------
# input model
# ---------------------------------------------------------------------------

class Window:
    """A fixed half-open budget window [start, end) with a limit.

    A failure counts only if `start <= failure_tick < end`.  The window is
    consumed by attempts *inside* the window: once an evaluation tick reaches
    `end` the window has lapsed, so it counts nothing.  A failure exactly at
    `end` is out of window for it.
    """

    __slots__ = ("start", "end", "limit")

    def __init__(self, spec, where):
        if not isinstance(spec, dict):
            raise InputError("%s must be an object" % where)
        start = _int_field(spec, "start", where)
        end = _int_field(spec, "end", where)
        if end <= start:
            raise InputError("%s must satisfy start < end (half-open interval)" % where)
        limit = _int_field(spec, "limit", where, minimum=1)
        if "span" in spec:
            span = spec["span"]
            if not _is_int(span) or span != end - start:
                raise InputError("%s span must equal end - start (%d)" % (where, end - start))
        self.start = start
        self.end = end
        self.limit = limit

    def contains(self, tick):
        return self.start <= tick < self.end

    def live(self, tick):
        """The window is still open for an attempt at `tick`."""
        return tick < self.end

    def tally(self, failure_ticks, tick):
        """Failures visible to an attempt at `tick`.

        Inside the window: failures at or before the attempt that fall in
        [start, end).  At or past `end`: the window has lapsed, so nothing.
        """
        if not self.live(tick):
            return []
        return [ft for ft in failure_ticks if self.start <= ft <= tick and ft < self.end]

    def to_json(self):
        return {"start": self.start, "end": self.end,
                "span": self.end - self.start, "limit": self.limit}


class AccountSpec:
    __slots__ = ("id", "window", "initial_device", "required_factors", "devices")

    def __init__(self, spec, where):
        if not isinstance(spec, dict):
            raise InputError("%s must be an object" % where)
        self.id = _str_field(spec, "id", where)
        self.window = Window(_field(spec, "window", where), where + ".window")
        self.initial_device = _str_field(spec, "initial_device", where)
        self.required_factors = _str_list(
            spec.get("required_factors", []), where + ".required_factors")
        self.devices = {}
        for index, dspec in enumerate(_list_field(spec, "devices", where, allow_empty=False)):
            dwhere = "%s.devices[%d]" % (where, index)
            if not isinstance(dspec, dict):
                raise InputError("%s must be an object" % dwhere)
            device_id = _str_field(dspec, "id", dwhere)
            if device_id in self.devices:
                raise InputError("%s duplicate device id %r" % (dwhere, device_id))
            self.devices[device_id] = Window(_field(dspec, "window", dwhere), dwhere + ".window")
        if self.initial_device not in self.devices:
            raise InputError("%s.initial_device %r is not declared"
                             % (where, self.initial_device))


class Event:
    __slots__ = ("id", "t", "type", "account", "device", "challenge",
                 "ticket", "flow", "expires_t", "factors", "src", "dst", "by", "raw")

    def __init__(self, spec, where, accounts):
        if not isinstance(spec, dict):
            raise InputError("%s must be an object" % where)
        self.id = _int_field(spec, "id", where, minimum=1)
        self.t = _int_field(spec, "t", where, minimum=0)
        self.type = _str_field(spec, "type", where)
        if self.type not in TICK_RANK:
            raise InputError("%s has unknown type %r" % (where, self.type))
        self.raw = spec
        self.account = spec.get("account")
        self.device = spec.get("device")
        self.challenge = spec.get("challenge")
        self.ticket = spec.get("ticket")
        self.flow = spec.get("flow")
        self.expires_t = spec.get("expires_t")
        self.factors = None
        self.src = None
        self.dst = None
        self.by = spec.get("by")

        if self.type not in ("revoke",):
            if not isinstance(self.account, str) or not self.account:
                raise InputError("%s requires a non-empty 'account'" % where)
            if self.account not in accounts:
                raise InputError("%s references undeclared account %r" % (where, self.account))

        if self.type in ("challenge", "failure", "success"):
            if not isinstance(self.device, str) or not self.device:
                raise InputError("%s requires a non-empty 'device'" % where)
            if self.device not in accounts[self.account].devices:
                raise InputError("%s references undeclared device %r for account %r"
                                 % (where, self.device, self.account))
            if not isinstance(self.challenge, str) or not self.challenge:
                raise InputError("%s requires a non-empty 'challenge'" % where)

        if self.type == "move":
            self.src = _str_field(spec, "from", where)
            self.dst = _str_field(spec, "to", where)
            for name in (self.src, self.dst):
                if name not in accounts[self.account].devices:
                    raise InputError("%s move references undeclared device %r" % (where, name))

        if self.type in ("ticket", "rescue", "revoke"):
            if not isinstance(self.ticket, str) or not self.ticket:
                raise InputError("%s requires a non-empty 'ticket'" % where)

        if self.type == "ticket":
            self.flow = _int_field(spec, "flow", where, minimum=1)
            self.expires_t = _int_field(spec, "expires_t", where, minimum=0)
            if self.expires_t <= self.t:
                raise InputError("%s expires_t must be greater than t" % where)
            self.factors = _str_list(_field(spec, "factors", where), where + ".factors")

        if self.type == "rescue":
            if "factors" in spec:
                self.factors = _str_list(spec["factors"], where + ".factors")
            else:
                self.factors = []
            if "flow" in spec:
                self.flow = _int_field(spec, "flow", where, minimum=1)
            if "device" in spec and self.device not in accounts[self.account].devices:
                raise InputError("%s references undeclared device %r for account %r"
                                 % (where, self.device, self.account))

        if self.type == "unfreeze":
            if not isinstance(self.by, str) or not self.by:
                raise InputError("%s requires a non-empty 'by'" % where)

    def order_key(self):
        return (self.t, TICK_RANK[self.type], self.id)

    def to_json(self):
        out = {"id": self.id, "t": self.t, "type": self.type}
        if self.account is not None:
            out["account"] = self.account
        if self.device is not None:
            out["device"] = self.device
        if self.challenge is not None:
            out["challenge"] = self.challenge
        if self.ticket is not None:
            out["ticket"] = self.ticket
        if self.type == "move":
            out["from"] = self.src
            out["to"] = self.dst
        return out


def load_input(payload, source="<payload>"):
    if not isinstance(payload, dict):
        raise InputError("%s: top level must be an object" % source)
    if payload.get("schema", SCHEMA) != SCHEMA:
        raise InputError("%s: schema must be %r" % (source, SCHEMA))
    raw_accounts = _list_field(payload, "accounts", source, allow_empty=False)
    if len(raw_accounts) > MAX_ACCOUNTS:
        raise InputError("%s: at most %d accounts, got %d"
                         % (source, MAX_ACCOUNTS, len(raw_accounts)))
    accounts = {}
    device_count = 0
    for index, spec in enumerate(raw_accounts):
        acc = AccountSpec(spec, "%s.accounts[%d]" % (source, index))
        if acc.id in accounts:
            raise InputError("%s: duplicate account id %r" % (source, acc.id))
        accounts[acc.id] = acc
        device_count += len(acc.devices)
    if device_count > MAX_DEVICES:
        raise InputError("%s: at most %d devices, got %d" % (source, MAX_DEVICES, device_count))

    raw_events = _list_field(payload, "events", source, allow_empty=False)
    if len(raw_events) > MAX_EVENTS:
        raise InputError("%s: at most %d events, got %d" % (source, MAX_EVENTS, len(raw_events)))
    events = []
    seen_ids = set()
    for index, spec in enumerate(raw_events):
        ev = Event(spec, "%s.events[%d]" % (source, index), accounts)
        if ev.id in seen_ids:
            raise InputError("%s: duplicate event id %d" % (source, ev.id))
        seen_ids.add(ev.id)
        events.append(ev)
    return accounts, events


# ---------------------------------------------------------------------------
# runtime state
# ---------------------------------------------------------------------------

class Ticket:
    __slots__ = ("id", "account", "flow", "expires_t", "factors", "issued_t",
                 "issued_by", "status", "consumed_at", "consumed_by",
                 "revoked_at", "revoked_by", "rejections")

    def __init__(self, ev):
        self.id = ev.ticket
        self.account = ev.account
        self.flow = ev.flow
        self.expires_t = ev.expires_t
        self.factors = list(ev.factors)
        self.issued_t = ev.t
        self.issued_by = ev.id
        self.status = TK_ISSUED
        self.consumed_at = None
        self.consumed_by = None
        self.revoked_at = None
        self.revoked_by = None
        self.rejections = []

    def live(self, tick):
        return self.status == TK_ISSUED and tick < self.expires_t

    def to_json(self):
        return {
            "id": self.id,
            "account": self.account,
            "flow": self.flow,
            "expires_t": self.expires_t,
            "factors": list(self.factors),
            "issued_t": self.issued_t,
            "issued_by_event": self.issued_by,
            "status": self.status,
            "consumed_at": self.consumed_at,
            "consumed_by_event": self.consumed_by,
            "revoked_at": self.revoked_at,
            "revoked_by_event": self.revoked_by,
            "rejections": list(self.rejections),
        }


class DeviceState:
    __slots__ = ("id", "window", "attempts", "retained", "wait", "trips")

    def __init__(self, device_id, window):
        self.id = device_id
        self.window = window
        self.attempts = []       # [(tick, event_id)] every failure on this device
        self.retained = False    # kept after the account migrated away
        self.wait = {
            "triggered_at": None, "trigger_count": None, "trigger_event": None,
            "lifted_at": None, "lifted_at_count": None, "lifted_by_ticket": None,
            "trip_count": 0, "trip_live": False,
        }
        self.trips = []          # every activation: {tick, count, event_id}

    def count(self, tick):
        """Failures this device window reports to an attempt at `tick`."""
        return len(self.window.tally([rec[0] for rec in self.attempts], tick))

    def counted_ids(self, tick):
        live = set(self.window.tally([rec[0] for rec in self.attempts], tick))
        return sorted(event_id for tick_, event_id in self.attempts
                      if tick_ in live and self.window.contains(tick_))

    def wait_active(self, tick):
        """A device wait is a cooling period inside the window.

        The ticket lift is good for exactly one trip: later failures inside the
        window that push the count past the lifted level re-arm it.
        """
        lift = self.wait["lifted_at_count"]
        count = self.count(tick)
        return count >= self.window.limit and (lift is None or count > lift)

    def to_json(self, tick):
        wait = {
            "active": self.wait_active(tick),
            "trigger_tick": self.wait["triggered_at"],
            "trigger_count": self.wait["trigger_count"],
            "trigger_event": self.wait["trigger_event"],
            "lifted_at_tick": self.wait["lifted_at"],
            "lifted_at_count": self.wait["lifted_at_count"],
            "lifted_by_ticket": self.wait["lifted_by_ticket"],
            "trip_count": self.wait["trip_count"],
        }
        return {
            "window": self.window.to_json(),
            "count": self.count(tick),
            "attempts": len(self.attempts),
            "in_window_failures": self.counted_ids(tick),
            "out_of_window_failures": sorted(
                event_id for tick_, event_id in self.attempts
                if not self.window.contains(tick_)),
            "retained": self.retained,
            "wait": wait,
            "trips": list(self.trips),
        }


class AccountState:
    __slots__ = ("spec", "failures", "strong", "current_device", "devices",
                 "moved_away", "move_gen", "moves", "successes", "dedup",
                 "challenge_log", "unfreezes")

    def __init__(self, spec):
        self.spec = spec
        self.failures = []       # [(tick, event_id, challenge, device)]
        self.strong = {
            "triggered_at": None, "trigger_count": None, "trigger_event": None,
            "lifted_at": None, "lifted_at_count": None, "lifted_by": None,
            "trip_count": 0, "trip_live": False,
        }
        self.current_device = spec.initial_device
        self.devices = {dev: DeviceState(dev, win) for dev, win in spec.devices.items()}
        self.moved_away = []
        self.move_gen = 0
        self.moves = []
        self.successes = {}      # challenge -> first success event id
        self.dedup = []          # one record per challenge, plus duplicates
        self.challenge_log = []
        self.unfreezes = []

    # -- counters --------------------------------------------------------
    def account_count(self, tick):
        return len(self.spec.window.tally([f[0] for f in self.failures], tick))

    def counted_failure_ids(self, tick):
        live = set(self.spec.window.tally([f[0] for f in self.failures], tick))
        return sorted(f[1] for f in self.failures
                      if f[0] in live and self.spec.window.contains(f[0]))

    def strong_active(self):
        """Strong freeze is sticky: only a manual unfreeze clears it.

        It does not lapse when the account window ages out.  A later failure
        that re-crosses the limit after an unfreeze is a new trip.
        """
        return self.strong["trip_live"]

    def device(self, device_id):
        return self.devices[device_id]

    def current(self):
        return self.devices[self.current_device]

    def peak_count(self):
        """Highest count the window ever reported, for freeze evidence."""
        ticks = sorted(f[0] for f in self.failures)
        best = 0
        for tick in ticks:
            if self.spec.window.live(tick):
                best = max(best, self.account_count(tick))
        return best

    def to_json(self, tick):
        strong = {
            "active": self.strong_active(),
            "trigger_tick": self.strong["triggered_at"],
            "trigger_count": self.strong["trigger_count"],
            "trigger_event": self.strong["trigger_event"],
            "lifted_at_tick": self.strong["lifted_at"],
            "lifted_at_count": self.strong["lifted_at_count"],
            "lifted_by": self.strong["lifted_by"],
            "trip_count": self.strong["trip_count"],
        }
        return {
            "window": self.spec.window.to_json(),
            "evaluated_at_tick": tick,
            "window_lapsed": not self.spec.window.live(tick),
            "count": self.account_count(tick),
            "peak_count": self.peak_count(),
            "counted_event_ids": self.counted_failure_ids(tick),
            "strong_freeze": strong,
            "current_device": self.current_device,
            "devices": {dev: state.to_json(tick)
                        for dev, state in sorted(self.devices.items())},
            "moved_away": list(self.moved_away),
            "move_generation": self.move_gen,
            "successes": dict(sorted(self.successes.items())),
        }


# ---------------------------------------------------------------------------
# engine
# ---------------------------------------------------------------------------

class Engine:
    def __init__(self, accounts_spec, events, source="<payload>"):
        self.source = source
        self.specs = accounts_spec
        self.events = sorted(events, key=Event.order_key)
        self.accounts = {acc_id: AccountState(spec) for acc_id, spec in accounts_spec.items()}
        self.tickets = {}
        self.effects = []
        self.trace = []
        self.verdicts = []
        self.snapshots = []
        self.rejections = []
        self._seq = 0

    # -- effect log ------------------------------------------------------
    def emit(self, kind, tick, event, **payload):
        self._seq += 1
        record = {"seq": self._seq, "tick": tick, "kind": kind, "event_id": event}
        record.update(payload)
        self.effects.append(record)
        return record

    def reject(self, ev, code, detail=None):
        record = {"event_id": ev.id, "tick": ev.t, "type": ev.type,
                  "account": ev.account, "code": code}
        if detail:
            record.update(detail)
        self.rejections.append(record)
        self.emit("event_rejected", ev.t, ev.id, code=code)
        self.trace.append({"event": ev.to_json(), "ok": False, "code": code,
                           "detail": detail or {}})
        return record

    # -- processing ------------------------------------------------------
    def run(self):
        by_tick = {}
        for ev in self.events:
            by_tick.setdefault(ev.t, []).append(ev)
        for tick in sorted(by_tick):
            for ev in by_tick[tick]:
                if ev.type == "challenge":
                    self.evaluate_challenge(ev)
                else:
                    self.apply(ev)
            self.snapshots.append(self.snapshot(tick))
        return self

    def apply(self, ev):
        handler = getattr(self, "_on_" + ev.type)
        handler(ev)

    # -- failure ---------------------------------------------------------
    def _on_failure(self, ev):
        acc = self.accounts[ev.account]
        if ev.device != acc.current_device:
            # Failure recorded against a device the account has already left.
            return self.reject(ev, REJ_DEVICE,
                               {"device": ev.device, "current_device": acc.current_device})
        acc.failures.append((ev.t, ev.id, ev.challenge, ev.device))
        self.emit("failure_counted", ev.t, ev.id, account=ev.account,
                  device=ev.device, challenge=ev.challenge, failed_tick=ev.t)

        device = acc.device(ev.device)
        device.attempts.append((ev.t, ev.id))
        self.emit("device_failure_counted", ev.t, ev.id, account=ev.account,
                  device=ev.device, in_window=device.window.contains(ev.t))

        self._check_account_freeze(acc, ev)
        self._check_device_wait(acc, device, ev)

        self.trace.append({"event": ev.to_json(), "ok": True, "code": "counted",
                           "detail": {"account_count": acc.account_count(ev.t),
                                      "device_count": device.count(ev.t)}})

    def _check_account_freeze(self, acc, ev):
        count = acc.account_count(ev.t)
        limit = acc.spec.window.limit
        if count < limit or acc.strong["trip_live"]:
            return
        acc.strong["triggered_at"] = ev.t
        acc.strong["trigger_count"] = count
        acc.strong["trigger_event"] = ev.id
        acc.strong["trip_live"] = True
        acc.strong["trip_count"] += 1
        self.emit("strong_freeze_triggered", ev.t, ev.id, account=acc.spec.id,
                  count=count, limit=limit, trip=acc.strong["trip_count"])

    def _check_device_wait(self, acc, device, ev):
        count = device.count(ev.t)
        limit = device.window.limit
        if count < limit or device.wait["trip_live"]:
            return
        device.wait["triggered_at"] = ev.t
        device.wait["trigger_count"] = count
        device.wait["trigger_event"] = ev.id
        device.wait["trip_live"] = True
        device.wait["trip_count"] += 1
        device.trips.append({"tick": ev.t, "count": count, "event_id": ev.id})
        self.emit("device_wait_triggered", ev.t, ev.id, account=acc.spec.id,
                  device=device.id, count=count, limit=limit, trip=device.wait["trip_count"])

    # -- success ---------------------------------------------------------
    def _on_success(self, ev):
        acc = self.accounts[ev.account]
        if ev.device != acc.current_device:
            return self.reject(ev, REJ_DEVICE,
                               {"device": ev.device, "current_device": acc.current_device})
        first = acc.successes.get(ev.challenge)
        if first is not None:
            acc.dedup.append({"tick": ev.t, "event_id": ev.id,
                              "account": acc.spec.id, "challenge": ev.challenge,
                              "kept_event_id": first, "duplicate": True,
                              "removed_failure_event_ids": []})
            self.emit("success_deduplicated", ev.t, ev.id, account=ev.account,
                      challenge=ev.challenge, kept=first)
            self.trace.append({"event": ev.to_json(), "ok": True,
                               "code": "duplicate_success",
                               "detail": {"first_event": first}})
            return
        acc.successes[ev.challenge] = ev.id
        self.emit("success_recorded", ev.t, ev.id, account=ev.account,
                  device=ev.device, challenge=ev.challenge)

        removed = self._dedup_challenge(acc, ev.challenge, ev)
        self.trace.append({"event": ev.to_json(), "ok": True, "code": "success_recorded",
                           "detail": {"removed_duplicate_failures": removed}})

    def _dedup_challenge(self, acc, challenge, ev):
        """Collapse repeated failure records of ONE challenge to the earliest.

        Scope is deliberately narrow: only records carrying this challenge are
        touched.  Other challenges, other windows and any freeze already
        triggered are left exactly as they were.
        """
        same = [f for f in acc.failures if f[2] == challenge]
        if len(same) <= 1:
            return []
        keep = same[0]
        drop = same[1:]
        drop_ids = {f[1] for f in drop}
        acc.failures = [f for f in acc.failures if f[1] not in drop_ids]
        for device in acc.devices.values():
            device.attempts = [rec for rec in device.attempts if rec[1] not in drop_ids]
        record = {"tick": ev.t, "event_id": ev.id, "account": acc.spec.id,
                  "challenge": challenge, "kept_event_id": keep[1],
                  "duplicate": False, "removed_failure_event_ids": sorted(drop_ids)}
        acc.dedup.append(record)
        self.emit("failure_deduplicated", ev.t, ev.id, account=acc.spec.id,
                  challenge=challenge, kept=keep[1], removed=sorted(drop_ids))
        return sorted(drop_ids)

    # -- device move -----------------------------------------------------
    def _on_move(self, ev):
        acc = self.accounts[ev.account]
        if ev.src != acc.current_device:
            return self.reject(ev, REJ_MOVE_SOURCE,
                               {"from": ev.src, "current_device": acc.current_device})
        old = acc.devices[ev.src]
        if ev.dst == ev.src:
            # A no-op move keeps the account on its device; it changes nothing,
            # so it must not bump the generation, retain anything, or imply a
            # real migration.
            acc.moves.append({
                "tick": ev.t, "event_id": ev.id, "account": ev.account,
                "from": ev.src, "to": ev.dst, "generation": acc.move_gen,
                "account_count_before": acc.account_count(ev.t),
                "account_count_after": acc.account_count(ev.t),
                "from_device_count": old.count(ev.t),
                "to_device_count": old.count(ev.t),
                "strong_freeze_active": acc.strong_active(),
                "no_op": True,
            })
            self.emit("device_move_no_op", ev.t, ev.id, account=ev.account,
                      device=ev.src)
            self.trace.append({"event": ev.to_json(), "ok": True, "code": "move_no_op",
                               "detail": {"device": ev.src}})
            return
        old.retained = True
        if ev.src not in acc.moved_away:
            acc.moved_away.append(ev.src)
        acc.current_device = ev.dst
        acc.move_gen += 1
        record = {
            "tick": ev.t,
            "event_id": ev.id,
            "account": ev.account,
            "from": ev.src,
            "to": ev.dst,
            "generation": acc.move_gen,
            "account_count_before": acc.account_count(ev.t),
            "account_count_after": acc.account_count(ev.t),
            "from_device_count": old.count(ev.t),
            "to_device_count": acc.devices[ev.dst].count(ev.t),
            "strong_freeze_active": acc.strong_active(),
        }
        acc.moves.append(record)
        self.emit("device_moved", ev.t, ev.id, account=ev.account, src=ev.src, dst=ev.dst)
        self.trace.append({"event": ev.to_json(), "ok": True, "code": "moved",
                           "detail": record})

    # -- ticket lifecycle ------------------------------------------------
    def _on_ticket(self, ev):
        if ev.ticket in self.tickets:
            return self.reject(ev, REJ_DUPLICATE_TICKET, {"ticket": ev.ticket})
        ticket = Ticket(ev)
        self.tickets[ev.ticket] = ticket
        self.emit("ticket_issued", ev.t, ev.id, ticket=ev.ticket, account=ev.account,
                  flow=ev.flow, expires_t=ev.expires_t, factors=list(ev.factors))
        self.trace.append({"event": ev.to_json(), "ok": True, "code": "issued",
                           "detail": {"expires_t": ev.expires_t}})

    def _on_revoke(self, ev):
        ticket = self.tickets.get(ev.ticket)
        if ticket is None:
            return self.reject(ev, REJ_UNKNOWN_TICKET, {"ticket": ev.ticket})
        if ev.account is not None and ev.account != ticket.account:
            return self.reject(ev, REJ_BINDING,
                               {"ticket": ev.ticket, "ticket_account": ticket.account,
                                "event_account": ev.account})
        if ticket.status == TK_CONSUMED:
            return self.reject(ev, REJ_ALREADY_CONSUMED, {"ticket": ev.ticket})
        if ticket.status == TK_REVOKED:
            return self.reject(ev, REJ_REVOKED, {"ticket": ev.ticket})
        ticket.status = TK_REVOKED
        ticket.revoked_at = ev.t
        ticket.revoked_by = ev.id
        self.emit("ticket_revoked", ev.t, ev.id, ticket=ev.ticket, account=ticket.account)
        self.trace.append({"event": ev.to_json(), "ok": True, "code": "revoked",
                           "detail": {"account": ticket.account}})

    def _on_rescue(self, ev):
        acc = self.accounts[ev.account]
        ticket = self.tickets.get(ev.ticket)
        if ticket is None:
            return self.reject(ev, REJ_UNKNOWN_TICKET, {"ticket": ev.ticket})
        if ticket.account != ev.account:
            return self.reject(ev, REJ_BINDING,
                               {"ticket": ev.ticket, "ticket_account": ticket.account,
                                "event_account": ev.account})
        if ev.flow is not None and ev.flow != ticket.flow:
            return self.reject(ev, REJ_BINDING,
                               {"ticket": ev.ticket, "ticket_flow": ticket.flow,
                                "event_flow": ev.flow})
        if ev.device is not None and ev.device != acc.current_device:
            return self.reject(ev, REJ_DEVICE,
                               {"device": ev.device, "current_device": acc.current_device})
        if ticket.status == TK_REVOKED:
            return self.reject(ev, REJ_REVOKED, {"ticket": ev.ticket,
                                                 "revoked_at": ticket.revoked_at})
        if ticket.status == TK_CONSUMED:
            return self.reject(ev, REJ_ALREADY_CONSUMED,
                               {"ticket": ev.ticket, "consumed_at": ticket.consumed_at,
                                "consumed_by": ticket.consumed_by})
        if not ticket.live(ev.t):
            return self.reject(ev, REJ_EXPIRED,
                               {"ticket": ev.ticket, "expires_t": ticket.expires_t,
                                "rescue_tick": ev.t})
        missing = sorted(set(acc.spec.required_factors) - set(ticket.factors))
        if missing:
            return self.reject(ev, REJ_FACTORS, {"ticket": ev.ticket, "missing": missing})
        not_presented = sorted(set(ticket.factors) - set(ev.factors))
        if not_presented:
            return self.reject(ev, REJ_FACTORS, {"ticket": ev.ticket,
                                                 "not_presented": not_presented})
        if acc.strong_active():
            self.emit("rescue_blocked_strong_freeze", ev.t, ev.id, account=ev.account,
                      ticket=ev.ticket)
            return self.reject(ev, REJ_STRONG_FREEZE,
                               {"ticket": ev.ticket,
                                "account_count": acc.account_count(ev.t),
                                "trigger_tick": acc.strong["triggered_at"]})

        device = acc.current()
        if not device.wait_active(ev.t):
            return self.reject(ev, REJ_NO_WAIT,
                               {"device": device.id, "device_count": device.count(ev.t),
                                "limit": device.window.limit})

        ticket.status = TK_CONSUMED
        ticket.consumed_at = ev.t
        ticket.consumed_by = ev.id
        device.wait["lifted_at"] = ev.t
        device.wait["lifted_at_count"] = device.count(ev.t)
        device.wait["lifted_by_ticket"] = ev.ticket
        device.wait["trip_live"] = False
        self.emit("ticket_consumed", ev.t, ev.id, ticket=ev.ticket, account=ev.account,
                  device=device.id, count=device.count(ev.t))
        self.emit("device_wait_lifted", ev.t, ev.id, account=ev.account,
                  device=device.id, ticket=ev.ticket, count=device.count(ev.t))
        self.trace.append({"event": ev.to_json(), "ok": True, "code": "consumed",
                           "detail": {"ticket": ev.ticket, "device": device.id,
                                      "lifted_at_count": device.count(ev.t)}})

    def _on_unfreeze(self, ev):
        acc = self.accounts[ev.account]
        if not acc.strong_active():
            return self.reject(ev, REJ_NOT_FROZEN,
                               {"account_count": acc.account_count(ev.t),
                                "limit": acc.spec.window.limit})
        acc.strong["lifted_at"] = ev.t
        acc.strong["lifted_at_count"] = acc.account_count(ev.t)
        acc.strong["lifted_by"] = ev.by
        acc.strong["trip_live"] = False
        acc.unfreezes.append({"tick": ev.t, "event_id": ev.id, "by": ev.by,
                              "count": acc.account_count(ev.t)})
        self.emit("strong_freeze_lifted", ev.t, ev.id, account=ev.account,
                  by=ev.by, count=acc.account_count(ev.t))
        self.trace.append({"event": ev.to_json(), "ok": True, "code": "unfrozen",
                           "detail": {"at_count": acc.account_count(ev.t)}})

    # -- challenge verdict ----------------------------------------------
    def evaluate_challenge(self, ev):
        """Decide allow / cooldown for one challenge and explain exactly why."""
        acc = self.accounts[ev.account]
        device = acc.device(ev.device)
        account_count = acc.account_count(ev.t)
        account_limit = acc.spec.window.limit
        device_count = device.count(ev.t)
        device_limit = device.window.limit
        strong = acc.strong_active()
        wait = device.wait_active(ev.t)
        reasons = []

        if strong:
            reasons.append({
                "code": R_STRONG_FREEZE,
                "count": account_count,
                "limit": account_limit,
                "trigger_tick": acc.strong["triggered_at"],
                "trigger_count": acc.strong["trigger_count"],
                "trigger_event": acc.strong["trigger_event"],
                "resolution": "manual_unfreeze",
            })
        if wait:
            reasons.append({
                "code": R_DEVICE_WAIT,
                "device": device.id,
                "count": device_count,
                "limit": device_limit,
                "trigger_tick": device.wait["triggered_at"],
                "trigger_count": device.wait["trigger_count"],
                "trigger_event": device.wait["trigger_event"],
                "window_end": device.window.end,
                "resolution": "ticket_or_window_end",
            })

        # Earliest tick at which the blocker affecting THIS device is gone.
        device_release = device.window.end if device.window.end > ev.t else None
        if strong:
            # A human must unfreeze; the ticket cannot.  After that, a device
            # wait on this device would still have to clear.
            next_tick = None
            after_unfreeze = device_release if wait else ev.t
        elif wait:
            next_tick = device_release
            after_unfreeze = None
        else:
            next_tick = ev.t
            after_unfreeze = None

        outcome = "cooldown" if reasons else "allow"
        verdict = {
            "event_id": ev.id,
            "tick": ev.t,
            "account": ev.account,
            "device": ev.device,
            "challenge": ev.challenge,
            "outcome": outcome,
            "reasons": reasons,
            "next_attempt_tick": next_tick,
            "after_manual_unfreeze_tick": after_unfreeze,
            "account_frozen": strong,
            "device_wait": wait,
            "counts": {
                "account": {"count": account_count, "limit": account_limit,
                            "window": [acc.spec.window.start, acc.spec.window.end]},
                "device": {"device": device.id, "count": device_count,
                           "limit": device_limit,
                           "window": [device.window.start, device.window.end]},
            },
            "ticket_liftable": bool(wait and not strong),
        }
        self.verdicts.append(verdict)
        acc.challenge_log.append(verdict)
        self.emit("challenge_verdict", ev.t, ev.id, account=ev.account,
                  device=ev.device, challenge=ev.challenge, outcome=outcome,
                  next_attempt_tick=next_tick,
                  reasons=[r["code"] for r in reasons])
        self.trace.append({"event": ev.to_json(), "ok": True,
                           "code": outcome, "detail": {"next_attempt_tick": next_tick}})

    # -- snapshots -------------------------------------------------------
    def visible(self, account_id, tick):
        """The state a reviewer could see at `tick`, in a replay-friendly shape."""
        acc = self.accounts[account_id]
        devices = {}
        for dev_id, dev in sorted(acc.devices.items()):
            devices[dev_id] = {
                "count": dev.count(tick),
                "failures": dev.counted_ids(tick),
                "retained": dev.retained,
                "wait_active": dev.wait_active(tick),
                "wait_trigger_tick": dev.wait["triggered_at"],
                "wait_lift_tick": dev.wait["lifted_at"],
                "wait_lift_count": dev.wait["lifted_at_count"],
                "window_open": dev.window.live(tick),
            }
        tickets = {}
        for tid, ticket in sorted(self.tickets.items()):
            if ticket.account == account_id:
                tickets[tid] = {"status": ticket.status,
                                "consumed_at": ticket.consumed_at,
                                "revoked_at": ticket.revoked_at,
                                "expires_t": ticket.expires_t}
        return {
            "count": acc.account_count(tick),
            "failures": acc.counted_failure_ids(tick),
            "strong_active": acc.strong_active(),
            "strong_trigger_tick": acc.strong["triggered_at"],
            "strong_lift_tick": acc.strong["lifted_at"],
            "strong_lift_count": acc.strong["lifted_at_count"],
            "current_device": acc.current_device,
            "devices": devices,
            "tickets": tickets,
            "move_generation": acc.move_gen,
            "window_open": acc.spec.window.live(tick),
        }

    def snapshot(self, tick):
        accounts = {acc_id: self.visible(acc_id, tick) for acc_id in sorted(self.accounts)}
        body = {"tick": tick, "accounts": accounts,
                "tickets": {tid: t.to_json() for tid, t in sorted(self.tickets.items())},
                "verdicts": [v["event_id"] for v in self.verdicts if v["tick"] <= tick]}
        return {"tick": tick, "digest": digest(body), "body": body,
                "effect_seq": self._seq}

    # -- report ----------------------------------------------------------
    @staticmethod
    def consumption_evidence(tid, ticket):
        """Proof a ticket was spent: issue record, binding, expiry and consumer."""
        ticket_json = ticket.to_json()
        evidence_fields = ("account", "flow", "issued_t", "issued_by_event",
                           "expires_t", "factors", "consumed_at", "consumed_by_event",
                           "status")
        row = {"ticket": tid}
        row.update({k: ticket_json[k] for k in evidence_fields if k in ticket_json})
        return row

    def report(self, horizon_tick):
        verdicts = list(self.verdicts)
        accounts = {}
        for acc_id in sorted(self.accounts):
            acc = self.accounts[acc_id]
            data = acc.to_json(horizon_tick)
            data["moves"] = acc.moves
            data["dedup"] = acc.dedup
            data["unfreezes"] = acc.unfreezes
            data["challenges"] = acc.challenge_log
            accounts[acc_id] = data
        return {
            "schema": SCHEMA,
            "source": self.source,
            "horizon": {
                "first_event_tick": min(e.t for e in self.events),
                "last_event_tick": max(e.t for e in self.events),
                "evaluated_at_tick": horizon_tick,
                "account_window_end_max": max(
                    s.window.end for s in self.specs.values()),
                "effect_count": len(self.effects),
            },
            "verdicts": verdicts,
            "accounts": accounts,
            "tickets": {tid: t.to_json() for tid, t in sorted(self.tickets.items())},
            "rejections": self.rejections,
            "ticket_consumption_evidence": [
                self.consumption_evidence(tid, t)
                for tid, t in sorted(self.tickets.items())
                if t.status == TK_CONSUMED
            ],
            "trace": self.trace,
            "effects": self.effects,
            "snapshots": [{"tick": s["tick"], "digest": s["digest"],
                           "effect_seq": s["effect_seq"]} for s in self.snapshots],
        }


# ---------------------------------------------------------------------------
# replay / verification
# ---------------------------------------------------------------------------

def replay_visible(effects, specs, account_id, tick):
    """Fold only the effect log (plus declared window bounds) into visible state.

    Deliberately independent of Engine.run(): counts are re-derived from raw
    failure ticks and the declared half-open windows, so a broken live path
    cannot silently agree with itself.
    """
    spec = specs[account_id]
    failures = []            # (tick, event_id)
    device_failures = {dev: [] for dev in spec.devices}   # dev -> [(tick, event_id)]
    current_device = spec.initial_device
    strong = {"trigger_tick": None, "lift_tick": None, "lift_count": None,
              "trip_live": False}
    wait = {dev: {"trigger_tick": None, "lift_tick": None, "lift_count": None}
            for dev in spec.devices}
    retained = {dev: False for dev in spec.devices}
    tickets = {}
    moves = 0

    for effect in effects:
        kind = effect["kind"]
        if kind == "failure_counted" and effect["account"] == account_id:
            failures.append((effect["failed_tick"], effect["event_id"]))
        elif kind == "device_failure_counted" and effect["account"] == account_id:
            device_failures[effect["device"]].append(
                (effect["tick"], effect["event_id"]))
        elif kind == "failure_deduplicated" and effect["account"] == account_id:
            removed = set(effect["removed"])
            failures = [f for f in failures if f[1] not in removed]
            for dev in device_failures:
                device_failures[dev] = [rec for rec in device_failures[dev]
                                        if rec[1] not in removed]
        elif kind == "strong_freeze_triggered" and effect["account"] == account_id:
            strong["trigger_tick"] = effect["tick"]
            strong["trip_live"] = True
        elif kind == "strong_freeze_lifted" and effect["account"] == account_id:
            strong["lift_tick"] = effect["tick"]
            strong["lift_count"] = effect["count"]
            strong["trip_live"] = False
        elif kind == "device_wait_triggered" and effect["account"] == account_id:
            wait[effect["device"]]["trigger_tick"] = effect["tick"]
        elif kind == "device_wait_lifted" and effect["account"] == account_id:
            wait[effect["device"]]["lift_tick"] = effect["tick"]
            wait[effect["device"]]["lift_count"] = effect["count"]
        elif kind == "device_moved" and effect["account"] == account_id:
            current_device = effect["dst"]
            retained[effect["src"]] = True
            moves += 1
        elif kind == "ticket_issued" and effect["account"] == account_id:
            tickets[effect["ticket"]] = {"status": TK_ISSUED, "consumed_at": None,
                                         "revoked_at": None,
                                         "expires_t": effect["expires_t"]}
        elif kind == "ticket_consumed" and effect["ticket"] in tickets:
            tickets[effect["ticket"]]["status"] = TK_CONSUMED
            tickets[effect["ticket"]]["consumed_at"] = effect["tick"]
        elif kind == "ticket_revoked" and effect["ticket"] in tickets:
            tickets[effect["ticket"]]["status"] = TK_REVOKED
            tickets[effect["ticket"]]["revoked_at"] = effect["tick"]

    counted = spec.window.tally([t for t, _ in failures], tick)

    devices = {}
    for dev, win in sorted(spec.devices.items()):
        ticks = [t for t, _ in device_failures[dev]]
        in_win = win.tally(ticks, tick)
        ids = {t for t in in_win}
        counted_ids = [i for t, i in device_failures[dev] if t in ids]
        lift = wait[dev]["lift_count"]
        devices[dev] = {
            "count": len(counted_ids),
            "failures": sorted(counted_ids),
            "retained": retained[dev],
            "wait_active": len(counted_ids) >= win.limit and (
                lift is None or len(counted_ids) > lift),
            "wait_trigger_tick": wait[dev]["trigger_tick"],
            "wait_lift_tick": wait[dev]["lift_tick"],
            "wait_lift_count": lift,
            "window_open": win.live(tick),
        }
    counted_ids = [i for t, i in failures if t in set(counted)]
    return {
        "count": len(counted_ids),
        "failures": sorted(counted_ids),
        "strong_active": bool(strong["trip_live"]),
        "strong_trigger_tick": strong["trigger_tick"],
        "strong_lift_tick": strong["lift_tick"],
        "strong_lift_count": strong["lift_count"],
        "current_device": current_device,
        "devices": devices,
        "tickets": tickets,
        "move_generation": moves,
        "window_open": spec.window.live(tick),
    }


def check_snapshot(engine, tick):
    """Assert the snapshot at `tick` is reproducible from the effect log alone."""
    snapshots = [s for s in engine.snapshots if s["tick"] == tick]
    if not snapshots:
        raise InputError("no snapshot at tick %d (known: %s)"
                         % (tick, ", ".join(str(s["tick"]) for s in engine.snapshots)))
    snapshot = snapshots[-1]
    effects = [e for e in engine.effects if e["tick"] <= tick]
    report = {
        "tick": tick,
        "digest": snapshot["digest"],
        "effect_count": len(effects),
        "accounts": {},
        "verdicts": [v for v in engine.verdicts if v["tick"] <= tick],
    }
    ok = True
    verdict_checks = []
    for acc_id in sorted(engine.specs):
        expected = snapshot["body"]["accounts"][acc_id]
        rebuilt = replay_visible(effects, engine.specs, acc_id, tick)
        match = canonical(expected) == canonical(rebuilt)
        ok = ok and match
        report["accounts"][acc_id] = {"match": match, "visible": rebuilt}
        if not match:
            report["accounts"][acc_id]["expected"] = expected

    # Re-derive each visible challenge verdict from rebuilt state at its OWN tick.
    for verdict in engine.verdicts:
        if verdict["tick"] > tick:
            continue
        at_tick = [e for e in engine.effects if e["tick"] <= verdict["tick"]]
        rebuilt = replay_visible(at_tick, engine.specs, verdict["account"],
                                 verdict["tick"])
        device = rebuilt["devices"][verdict["device"]]
        allow = not rebuilt["strong_active"] and not device["wait_active"]
        expected_outcome = "allow" if allow else "cooldown"
        match = expected_outcome == verdict["outcome"]
        ok = ok and match
        verdict_checks.append({
            "event_id": verdict["event_id"],
            "tick": verdict["tick"],
            "recorded": verdict["outcome"],
            "recomputed": expected_outcome,
            "match": match,
        })
    report["verdict_replay"] = verdict_checks
    report["ok"] = ok
    return report


def tick_walk(engine, account_id, until=None):
    """Per-tick reference table for one account."""
    acc = engine.accounts[account_id]
    spec = acc.spec
    start = min(e.t for e in engine.events)
    stop = until if until is not None else max(
        max(e.t for e in engine.events), spec.window.end,
        max(win.end for win in spec.devices.values())) + 1
    rows = []
    for tick in range(start, stop + 1):
        effects = [e for e in engine.effects if e["tick"] <= tick]
        visible = replay_visible(effects, engine.specs, account_id, tick)
        device = visible["devices"][visible["current_device"]]
        strong = visible["strong_active"]
        wait = device["wait_active"]
        if strong:
            end = spec.devices[visible["current_device"]].end
            outcome, nxt, after = "cooldown", None, (
                (end if end > tick else None) if wait else tick)
        elif wait:
            end = spec.devices[visible["current_device"]].end
            outcome, nxt, after = "cooldown", (end if end > tick else None), None
        else:
            outcome, nxt, after = "allow", tick, None
        rows.append({
            "tick": tick,
            "account_count": visible["count"],
            "device": visible["current_device"],
            "device_count": device["count"],
            "strong_freeze": strong,
            "device_wait": wait,
            "outcome": outcome,
            "next_attempt_tick": nxt,
            "after_manual_unfreeze_tick": after,
        })
    return rows


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------

def render_text(report, walk=None):
    lines = []
    push = lines.append
    horizon = report["horizon"]
    push("MFA RISK RE-REVIEW  (%s)" % report["schema"])
    push("source: %s" % report["source"])
    push("events: %d   ticks: %d..%d   effects: %d"
         % (len(report["trace"]), horizon["first_event_tick"],
            horizon["last_event_tick"], horizon["effect_count"]))
    push("")

    push("CHALLENGE VERDICTS")
    push("  %-4s %-5s %-10s %-8s %-12s %-9s %-8s %s"
         % ("id", "tick", "account", "device", "challenge", "outcome",
            "next", "reasons"))
    for v in report["verdicts"]:
        reasons = ",".join(r["code"] for r in v["reasons"]) or "-"
        nxt = "human" if v["next_attempt_tick"] is None else str(v["next_attempt_tick"])
        push("  %-4d %-5d %-10s %-8s %-12s %-9s %-8s %s"
             % (v["event_id"], v["tick"], v["account"], v["device"],
                v["challenge"], v["outcome"], nxt, reasons))
    push("")

    push("ACCOUNTS")
    for acc_id, acc in report["accounts"].items():
        win = acc["window"]
        strong = acc["strong_freeze"]
        push("  %s  window=[%d,%d) limit=%d  count=%d  peak=%d%s  strong_freeze=%s"
             % (acc_id, win["start"], win["end"], win["limit"], acc["count"],
                acc["peak_count"], "  (window lapsed)" if acc["window_lapsed"] else "",
                "ACTIVE" if strong["active"] else "clear"))
        if strong["trigger_tick"] is not None:
            push("    trigger: tick=%d count=%d event=%d trips=%d"
                 % (strong["trigger_tick"], strong["trigger_count"],
                    strong["trigger_event"], strong["trip_count"]))
        if strong["lifted_at_tick"] is not None:
            push("    manual unfreeze: tick=%d at_count=%d by=%s"
                 % (strong["lifted_at_tick"], strong["lifted_at_count"],
                    strong["lifted_by"]))
        push("    current_device=%s move_generation=%d"
             % (acc["current_device"], acc["move_generation"]))
        for dev_id, dev in acc["devices"].items():
            wait = dev["wait"]
            push("    device %-8s window=[%d,%d) limit=%d count=%d%s  wait=%s%s"
                 % (dev_id, dev["window"]["start"], dev["window"]["end"],
                    dev["window"]["limit"], dev["count"],
                    "  retained" if dev["retained"] else "",
                    "ACTIVE" if wait["active"] else "clear",
                    ("  lifted@%d" % wait["lifted_at_tick"])
                    if wait["lifted_at_tick"] is not None else ""))
            if wait["trigger_tick"] is not None:
                push("      trigger: tick=%d count=%d event=%d trips=%d"
                     % (wait["trigger_tick"], wait["trigger_count"],
                        wait["trigger_event"], wait["trip_count"]))
        for move in acc["moves"]:
            push("    move #%d tick=%d %s -> %s (account count %d -> %d, old device count %d)"
                 % (move["generation"], move["tick"], move["from"], move["to"],
                    move["account_count_before"], move["account_count_after"],
                    move["from_device_count"]))
        for record in acc["dedup"]:
            if record["duplicate"]:
                push("    success dedup tick=%d challenge=%s kept_event=%d"
                     % (record["tick"], record["challenge"], record["kept_event_id"]))
            elif record["removed_failure_event_ids"]:
                push("    failure dedup tick=%d challenge=%s kept=%d removed=%s"
                     % (record["tick"], record["challenge"], record["kept_event_id"],
                        record["removed_failure_event_ids"]))
    push("")

    push("TICKETS")
    for tid, ticket in report["tickets"].items():
        push("  %-8s account=%-8s flow=%d expires_t=%d status=%s"
             % (tid, ticket["account"], ticket["flow"], ticket["expires_t"],
                ticket["status"]))
        push("    factors=%s issued=%d" % (ticket["factors"], ticket["issued_t"]))
        if ticket["consumed_at"] is not None:
            push("    consumed: tick=%d by_event=%d" % (ticket["consumed_at"],
                                                        ticket["consumed_by_event"]))
        if ticket["revoked_at"] is not None:
            push("    revoked: tick=%d by_event=%d" % (ticket["revoked_at"],
                                                       ticket["revoked_by_event"]))
    if not report["tickets"]:
        push("  (none)")
    push("")

    push("REJECTED EVENTS")
    if report["rejections"]:
        for item in report["rejections"]:
            push("  event %-3d tick=%-3d %-9s %-10s %s"
                 % (item["event_id"], item["tick"], item["type"],
                    item.get("account") or "-", item["code"]))
    else:
        push("  (none)")
    push("")

    push("SNAPSHOTS")
    for snap in report["snapshots"]:
        push("  tick=%-3d effects=%-3d digest=%s"
             % (snap["tick"], snap["effect_seq"], snap["digest"][:16]))
    push("")

    if walk:
        push("TICK WALK")
        push("  %-5s %-7s %-8s %-7s %-9s %-9s %-9s %-6s %s"
             % ("tick", "acc_cnt", "device", "dev_cnt", "strong", "dev_wait",
                "outcome", "next", "after_unfreeze"))
        for row in walk:
            push("  %-5d %-7d %-8s %-7d %-9s %-9s %-9s %-6s %s"
                 % (row["tick"], row["account_count"], row["device"],
                    row["device_count"], row["strong_freeze"], row["device_wait"],
                    row["outcome"],
                    "-" if row["next_attempt_tick"] is None
                    else row["next_attempt_tick"],
                    "-" if row["after_manual_unfreeze_tick"] is None
                    else row["after_manual_unfreeze_tick"]))
        push("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build(payload, source):
    specs, events = load_input(payload, source)
    engine = Engine(specs, events, source).run()
    last_tick = max(e.t for e in events)
    report = engine.report(last_tick)
    walk = None
    if len(specs) == 1:
        walk = tick_walk(engine, next(iter(specs)))
        report["tick_walk"] = walk
    return engine, report, walk


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="mfa_rereview",
        description="Replay synthetic MFA events and explain failure budgets, "
                    "cooldowns and recovery-ticket consumption.")
    parser.add_argument("input", help="scenario JSON file (use - for stdin)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--out", help="write the rendered report to this file")
    parser.add_argument("--check-snapshot", type=int, metavar="TICK",
                        help="reproduce the snapshot at TICK from the effect log")
    parser.add_argument("--walk", action="store_true",
                        help="force the per-tick table (only valid for 1 account)")
    args = parser.parse_args(argv)

    try:
        if args.input == "-":
            payload = json.load(sys.stdin)
            source = "<stdin>"
        else:
            with open(args.input, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
            source = args.input
    except (OSError, ValueError) as exc:
        sys.stderr.write("input error: %s\n" % exc)
        return 2

    try:
        engine, report, walk = build(payload, source)
        if args.walk and walk is None:
            raise InputError("--walk requires exactly one account")
        if args.check_snapshot is not None:
            check = check_snapshot(engine, args.check_snapshot)
            report["snapshot_check"] = check
            if not check["ok"]:
                sys.stderr.write("snapshot check FAILED at tick %d\n" % args.check_snapshot)
    except InputError as exc:
        sys.stderr.write("input error: %s\n" % exc)
        return 2

    if args.format == "json":
        text = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False)
    else:
        text = render_text(report, walk)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    else:
        sys.stdout.write(text + "\n")

    if args.check_snapshot is not None and not report["snapshot_check"]["ok"]:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
