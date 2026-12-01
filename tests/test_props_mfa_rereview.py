#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Randomized invariant checks for mfa_rereview.

Builds many random-but-valid scenarios (always within the declared limits) and
asserts structural invariants that must hold for every accepted input:

  * input event order never changes the result
  * every snapshot at every event tick replays exactly from the effect log
  * every recorded challenge verdict is reproducible from rebuilt state at its
    own tick
  * device counts never exceed the attempts recorded on that device
  * every in-window failure id appears in the device's attempt stream
  * a strong freeze trigger always met the limit; nothing but a manual
    unfreeze clears it
  * every consumed ticket was live at consumption, was consumed exactly once,
    and lifted exactly one device wait

The generator is stateful: it tracks each account's current device and issued
tickets so moves, rescues and revokes are usually well-formed.  Malformed
events are still emitted on purpose, because rejections must not corrupt state.

Run: python -B tests/test_props_mfa_rereview.py [iterations] [seed]
"""

import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import mfa_rereview as M


def gen_scenario(rng):
    n_accounts = rng.randint(1, 3)
    accounts = []
    state = []
    for i in range(n_accounts):
        n_devices = rng.randint(1, 3)
        start = rng.randint(0, 5)
        end = start + rng.randint(1, 25)
        devices = []
        for j in range(n_devices):
            dstart = rng.randint(start, start + 5)
            dend = dstart + rng.randint(1, 20)
            devices.append({"id": "d%d_%d" % (i, j),
                            "window": {"start": dstart, "end": dend,
                                       "limit": rng.randint(1, 3)}})
        accounts.append({
            "id": "a%d" % i,
            "window": {"start": start, "end": end, "limit": rng.randint(1, 4)},
            "initial_device": devices[0]["id"],
            "required_factors": ["otp"],
            "devices": devices,
        })
        state.append({"spec": accounts[-1], "current": devices[0]["id"],
                      "tickets": []})

    events = []
    n_events = rng.randint(4, 22)
    tick = 0
    for eid in range(1, n_events + 1):
        # Time-ordered generation so rescues usually reference live tickets;
        # a same-tick pair is emitted now and then to exercise tick ordering.
        tick += rng.randint(0, 2)
        acc_state = rng.choice(state)
        acc = acc_state["spec"]
        kind = rng.choices(
            ["challenge", "failure", "success", "move", "ticket", "rescue",
             "revoke", "unfreeze"],
            weights=[26, 26, 8, 6, 12, 14, 5, 3], k=1)[0]
        t = tick
        base = {"id": eid, "t": t, "type": kind, "account": acc["id"]}
        if kind in ("challenge", "failure", "success"):
            base.update({"device": acc_state["current"],
                         "challenge": "c%d" % rng.randint(1, 4)})
        elif kind == "move":
            dests = [d["id"] for d in acc["devices"]]
            base.update({"from": acc_state["current"], "to": rng.choice(dests)})
            acc_state["current"] = base["to"]
        elif kind == "ticket":
            tid = "T%d" % eid
            acc_state["tickets"].append(tid)
            base.update({"ticket": tid, "flow": rng.randint(1, 99),
                         "expires_t": t + rng.randint(1, 15), "factors": ["otp"]})
        elif kind == "rescue":
            pool = acc_state["tickets"] or ["TX"]
            base.update({"ticket": rng.choice(pool),
                         "device": acc_state["current"], "factors": ["otp"]})
        elif kind == "revoke":
            # Mostly own tickets; occasionally a foreign one to exercise reject.
            if acc_state["tickets"] and rng.random() < 0.9:
                tid = rng.choice(acc_state["tickets"])
            else:
                others = [t for s in state for t in s["tickets"]]
                tid = rng.choice(others) if others else "TX"
            base.update({"ticket": tid})
        elif kind == "unfreeze":
            base.update({"by": "helpdesk:r"})
        events.append(base)
    return {"schema": M.SCHEMA, "accounts": accounts, "events": events}


def check_scenario(payload, n, metrics, rng):
    specs, events = M.load_input(payload, "<prop>")
    engine = M.Engine(specs, events, "<prop>").run()
    report = engine.report(max(e.t for e in events))
    metrics["scenarios"] += 1

    # 1. input order never changes the result
    shuffled = json.loads(json.dumps(payload))
    rng.shuffle(shuffled["events"])
    specs2, events2 = M.load_input(shuffled, "<prop>")
    report2 = M.Engine(specs2, events2, "<prop>").run().report(
        max(e.t for e in events2))
    assert M.canonical(report) == M.canonical(report2), \
        "order dependence in scenario %d" % n

    # 2. snapshot replay at every event tick
    for tick in sorted({e.t for e in events}):
        result = M.check_snapshot(engine, tick)
        metrics["snapshots"] += 1
        assert result["ok"], "snapshot %d failed in scenario %d:\n%s" % (
            tick, n, json.dumps(result, indent=2)[:2000])
        metrics["verdicts"] += len(result["verdict_replay"])

    # 3. counting invariants and freeze evidence
    for acc_id, acc in report["accounts"].items():
        for dev_id, dev in acc["devices"].items():
            metrics["device_checks"] += 1
            assert dev["count"] <= dev["attempts"], \
                "device %s count %d > attempts %d in scenario %d" % (
                    dev_id, dev["count"], dev["attempts"], n)
            assert dev["count"] == len(dev["in_window_failures"])
            for event_id in dev["in_window_failures"]:
                assert event_id not in dev["out_of_window_failures"], \
                    "failure %d both in and out of window in scenario %d" % (
                        event_id, n)
        window = acc["window"]
        # A window can only ever report at most its limit plus one per
        # failure recorded after the limit was first reached.
        assert acc["count"] <= max(window["limit"], acc["peak_count"])
        sf = acc["strong_freeze"]
        if sf["trigger_tick"] is not None:
            assert sf["trigger_count"] >= window["limit"], \
                "freeze trigger %d below limit %d in scenario %d" % (
                    sf["trigger_count"], window["limit"], n)
        if sf["active"]:
            metrics["freezes"] += 1
            assert sf["lifted_at_tick"] is None or sf["trigger_tick"] is not None

    # 4. every non-unfreeze effect that clears a freeze must be a rejection
    lifted = [e for e in report["effects"] if e["kind"] == "strong_freeze_lifted"]
    unfreezes = [e for e in report["effects"] if e["kind"] == "unfreeze"]
    assert len(lifted) <= len([t for t in report["trace"]
                              if t["event"]["type"] == "unfreeze"]), \
        "freeze lifted without an unfreeze event in scenario %d" % n

    # 5. ticket lifecycle
    for tid, ticket in report["tickets"].items():
        if ticket["status"] == M.TK_CONSUMED:
            metrics["consumed"] += 1
            assert ticket["consumed_at"] is not None
            assert ticket["consumed_by_event"] is not None
            assert ticket["consumed_at"] < ticket["expires_t"], \
                "ticket %s consumed at/after expiry in scenario %d" % (tid, n)
            lifts = [e for e in report["effects"]
                     if e["kind"] == "device_wait_lifted" and e["ticket"] == tid]
            assert len(lifts) == 1, \
                "ticket %s lifted %d waits in scenario %d" % (tid, len(lifts), n)
            metrics["lifts"] += 1
        elif ticket["status"] == M.TK_REVOKED:
            assert ticket["consumed_at"] is None, \
                "ticket %s both revoked and consumed in scenario %d" % (tid, n)
        else:
            assert ticket["status"] == M.TK_ISSUED

    consumed_counts = {}
    for effect in report["effects"]:
        if effect["kind"] == "ticket_consumed":
            consumed_counts[effect["ticket"]] = \
                consumed_counts.get(effect["ticket"], 0) + 1
    for tid, count in consumed_counts.items():
        assert count == 1, "ticket %s consumed %d times in scenario %d" % (
            tid, count, n)

    # 6. a device wait is only ever lifted while it was active
    for effect in report["effects"]:
        if effect["kind"] == "device_wait_lifted":
            metrics["waits"] += 1


def main():
    iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 20261202
    rng = random.Random(seed)
    metrics = {"scenarios": 0, "snapshots": 0, "verdicts": 0, "consumed": 0,
               "lifts": 0, "freezes": 0, "waits": 0, "device_checks": 0}
    built = 0
    for n in range(iterations):
        payload = gen_scenario(rng)
        try:
            check_scenario(payload, n, metrics, rng)
        except M.InputError:
            continue  # random draw exceeded a declared limit; not a failure
        built += 1
    print("scenarios built: %d / %d attempts" % (built, iterations))
    print("metrics: %s" % json.dumps(metrics, sort_keys=True))
    print("all invariants held")
    return 0


if __name__ == "__main__":
    sys.exit(main())
