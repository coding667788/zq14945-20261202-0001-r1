#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Contract tests for mfa_rereview.

Run: python -B tests/test_mfa_rereview.py
Exit 0 = all pass.
"""

import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import mfa_rereview as M

PASS = []
FAIL = []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    if not cond:
        print("FAIL %s %s" % (name, detail))


def build(payload):
    engine, report, walk = M.build(payload, "<test>")
    return engine, report, walk


def acct(acc_id, window, devices, initial=None, factors=None):
    return {
        "id": acc_id,
        "window": window,
        "initial_device": initial or devices[0]["id"],
        "required_factors": factors or [],
        "devices": devices,
    }


def ev(**kw):
    return kw


# ---------------------------------------------------------------------------
# 1. single-account per-tick reference
# ---------------------------------------------------------------------------
def test_tick_walk_reference():
    payload = {
        "accounts": [acct("alice",
                          {"start": 0, "end": 10, "limit": 3},
                          [{"id": "dev-a", "window": {"start": 0, "end": 8, "limit": 2}}])],
        "events": [
            ev(id=1, t=0, type="challenge", account="alice", device="dev-a", challenge="c1"),
            ev(id=2, t=1, type="failure", account="alice", device="dev-a", challenge="c1"),
            ev(id=3, t=2, type="failure", account="alice", device="dev-a", challenge="c2"),
            ev(id=4, t=3, type="success", account="alice", device="dev-a", challenge="c2"),
            ev(id=5, t=6, type="failure", account="alice", device="dev-a", challenge="c4"),
            ev(id=6, t=7, type="challenge", account="alice", device="dev-a", challenge="c5"),
        ],
    }
    engine, report, walk = build(payload)
    rows = {r["tick"]: r for r in walk}

    # tick 3: success must NOT lower the counts
    check("success keeps account count", rows[3]["account_count"] == 2,
          rows[3])
    check("success keeps device count", rows[3]["device_count"] == 2, rows[3])
    # device wait from tick 2
    check("device wait active at 2", rows[2]["device_wait"] is True, rows[2])
    check("device wait next=8", rows[2]["next_attempt_tick"] == 8, rows[2])
    # tick 6 third failure -> strong freeze
    check("strong freeze at 6", rows[6]["strong_freeze"] is True, rows[6])
    check("strong freeze next is human", rows[6]["next_attempt_tick"] is None, rows[6])
    # device window end 8: device wait clears
    check("device wait clears at 8", rows[8]["device_wait"] is False, rows[8])
    # account window still frozen past device end
    check("strong survives device end", rows[9]["strong_freeze"] is True, rows[9])
    check("strong survives account end", rows[10]["strong_freeze"] is True, rows[10])
    # account window lapsed past 10
    check("account window lapsed at 10", rows[10]["account_count"] == 0, rows[10])


# ---------------------------------------------------------------------------
# 2. exactly-out-of-window boundaries
# ---------------------------------------------------------------------------
def test_boundary_exclusion():
    payload = {
        "accounts": [acct("bob",
                          {"start": 10, "end": 20, "limit": 3},
                          [{"id": "phone", "window": {"start": 10, "end": 16, "limit": 2}}])],
        "events": [
            # before window start: never counts
            ev(id=1, t=9, type="failure", account="bob", device="phone", challenge="pre"),
            ev(id=2, t=10, type="failure", account="bob", device="phone", challenge="a"),
            ev(id=3, t=14, type="challenge", account="bob", device="phone", challenge="c1"),
            ev(id=4, t=15, type="failure", account="bob", device="phone", challenge="b"),
            ev(id=5, t=15, type="challenge", account="bob", device="phone", challenge="c2"),
            # exactly at device end: out of device window, inside account window
            ev(id=6, t=16, type="failure", account="bob", device="phone", challenge="c"),
            ev(id=7, t=16, type="challenge", account="bob", device="phone", challenge="c3"),
            ev(id=8, t=19, type="failure", account="bob", device="phone", challenge="d"),
            ev(id=9, t=19, type="challenge", account="bob", device="phone", challenge="c4"),
            # exactly at account end: counts nowhere
            ev(id=10, t=20, type="failure", account="bob", device="phone", challenge="e"),
            ev(id=11, t=20, type="challenge", account="bob", device="phone", challenge="c5"),
        ],
    }
    engine, report, walk = build(payload)
    verdicts = {v["event_id"]: v for v in report["verdicts"]}
    rows = {r["tick"]: r for r in walk}

    # t=9 failure must not count at all
    check("pre-window failure ignored", rows[9]["account_count"] == 0, rows[9])
    # challenge at 14: 1 failure
    check("c1 sees 1 account failure", verdicts[3]["counts"]["account"]["count"] == 1)
    # at t=15 device hits 2 -> wait
    check("c2 in device wait", verdicts[5]["outcome"] == "cooldown")
    check("c2 next is device end", verdicts[5]["next_attempt_tick"] == 16,
          verdicts[5]["next_attempt_tick"])
    # t=16 failure is exactly at device end -> NOT counted by device window
    check("t16 not in device window", rows[16]["device_count"] == 0, rows[16])
    # but it IS inside account window [10,20)
    check("t16 in account window", rows[16]["account_count"] == 3, rows[16])
    # challenge at 16: account 3 == limit 3 -> strong freeze
    check("c3 strong frozen", verdicts[7]["outcome"] == "cooldown")
    check("c3 reason strong", any(r["code"] == M.R_STRONG_FREEZE
                                   for r in verdicts[7]["reasons"]))
    # challenge at 20: account window lapsed -> count 0, but strong freeze sticky
    check("t20 account count lapsed", rows[20]["account_count"] == 0, rows[20])
    check("t20 still frozen", rows[20]["strong_freeze"] is True, rows[20])
    # the t=20 failure is out of window entirely
    acct_state = report["accounts"]["bob"]
    check("t20 failure out of window", 10 not in acct_state["counted_event_ids"])

    # explicit window evidence
    dev = acct_state["devices"]["phone"]
    check("device out-of-window list", 6 in dev["out_of_window_failures"], dev)
    check("device window t16 excluded", 6 not in dev["in_window_failures"], dev)


# ---------------------------------------------------------------------------
# 3. same-tick ticket grab: revoke/rescue/failure/success order
# ---------------------------------------------------------------------------
def test_same_tick_grab():
    payload = {
        "accounts": [acct("carol",
                          {"start": 0, "end": 60, "limit": 9},
                          [{"id": "tab", "window": {"start": 0, "end": 50, "limit": 2}}])],
        "events": [
            ev(id=1, t=1, type="failure", account="carol", device="tab", challenge="a"),
            ev(id=2, t=2, type="failure", account="carol", device="tab", challenge="b"),
            ev(id=3, t=3, type="ticket", account="carol", ticket="T1", flow=1, expires_t=30,
               factors=["otp"]),
            ev(id=4, t=3, type="ticket", account="carol", ticket="T2", flow=2, expires_t=30,
               factors=["otp"]),
            # both rescues same tick: lower event id wins deterministically
            ev(id=6, t=4, type="rescue", account="carol", device="tab", ticket="T1", factors=["otp"]),
            ev(id=5, t=4, type="rescue", account="carol", device="tab", ticket="T2", factors=["otp"]),
            ev(id=7, t=5, type="challenge", account="carol", device="tab", challenge="c1"),
        ],
    }
    engine, report, walk = build(payload)
    # event id 5 has lower id -> applied first -> consumes T2
    tickets = report["tickets"]
    check("T2 consumed by id 5", tickets["T2"]["status"] == M.TK_CONSUMED,
          tickets["T2"])
    check("T1 not consumed", tickets["T1"]["status"] == M.TK_ISSUED, tickets["T1"])
    check("T2 consumer is event 5", tickets["T2"]["consumed_by_event"] == 5)
    # second rescue in same tick sees wait already lifted
    rejects = [r for r in report["rejections"] if r["event_id"] == 6]
    check("second same-tick rescue rejected", len(rejects) == 1 and
          rejects[0]["code"] == M.REJ_NO_WAIT, rejects)

    # revoke before rescue on the same tick
    payload2 = {
        "accounts": [acct("dan",
                          {"start": 0, "end": 60, "limit": 9},
                          [{"id": "tab", "window": {"start": 0, "end": 50, "limit": 2}}])],
        "events": [
            ev(id=1, t=1, type="failure", account="dan", device="tab", challenge="a"),
            ev(id=2, t=2, type="failure", account="dan", device="tab", challenge="b"),
            ev(id=3, t=3, type="ticket", account="dan", ticket="TX", flow=1, expires_t=30,
               factors=["otp"]),
            # rescue has lower id than revoke, but revoke must apply first
            ev(id=4, t=5, type="rescue", account="dan", device="tab", ticket="TX", factors=["otp"]),
            ev(id=9, t=5, type="revoke", account="dan", ticket="TX"),
        ],
    }
    engine2, report2, _ = build(payload2)
    check("same-tick revoke precedes rescue",
          report2["tickets"]["TX"]["status"] == M.TK_REVOKED,
          report2["tickets"]["TX"])
    rej = [r for r in report2["rejections"] if r["event_id"] == 4]
    check("rescue saw revoked ticket", rej and rej[0]["code"] == M.REJ_REVOKED, rej)

    # rescue before failure / success on same tick
    payload3 = {
        "accounts": [acct("eve",
                          {"start": 0, "end": 60, "limit": 9},
                          [{"id": "tab", "window": {"start": 0, "end": 50, "limit": 2}}])],
        "events": [
            ev(id=1, t=1, type="failure", account="eve", device="tab", challenge="a"),
            ev(id=2, t=2, type="failure", account="eve", device="tab", challenge="b"),
            ev(id=3, t=3, type="ticket", account="eve", ticket="TY", flow=1, expires_t=30,
               factors=["otp"]),
            ev(id=4, t=4, type="rescue", account="eve", device="tab", ticket="TY", factors=["otp"]),
            ev(id=5, t=4, type="failure", account="eve", device="tab", challenge="c"),
            ev(id=6, t=4, type="challenge", account="eve", device="tab", challenge="c2"),
        ],
    }
    engine3, report3, _ = build(payload3)
    # rescue lifts wait, then failure re-arms it (count 3 > lifted 2)
    v = [x for x in report3["verdicts"] if x["event_id"] == 6][0]
    check("failure after rescue re-arms wait", v["device_wait"] is True, v)
    check("re-armed wait is cooldown", v["outcome"] == "cooldown", v)


# ---------------------------------------------------------------------------
# 4. migration: account freeze survives device change
# ---------------------------------------------------------------------------
def test_migration_keeps_account_freeze():
    payload = {
        "accounts": [acct("erin",
                          {"start": 0, "end": 50, "limit": 3},
                          [{"id": "old", "window": {"start": 0, "end": 40, "limit": 2}},
                           {"id": "new", "window": {"start": 0, "end": 40, "limit": 2}}])],
        "events": [
            ev(id=1, t=1, type="failure", account="erin", device="old", challenge="a"),
            ev(id=2, t=2, type="failure", account="erin", device="old", challenge="b"),
            ev(id=3, t=3, type="failure", account="erin", device="old", challenge="c"),
            ev(id=4, t=4, type="challenge", account="erin", device="old", challenge="c1"),
            ev(id=5, t=5, type="move", account="erin", **{"from": "old", "to": "new"}),
            ev(id=6, t=6, type="challenge", account="erin", device="new", challenge="c2"),
            ev(id=7, t=7, type="ticket", account="erin", ticket="TR", flow=1, expires_t=30,
               factors=["otp"]),
            ev(id=8, t=8, type="rescue", account="erin", device="new", ticket="TR",
               factors=["otp"]),
        ],
    }
    engine, report, walk = build(payload)
    verdicts = {v["event_id"]: v for v in report["verdicts"]}
    check("pre-move challenge frozen", verdicts[4]["outcome"] == "cooldown")
    check("post-move challenge frozen", verdicts[6]["outcome"] == "cooldown")
    check("post-move still strong", any(r["code"] == M.R_STRONG_FREEZE
                                        for r in verdicts[6]["reasons"]))
    acct_state = report["accounts"]["erin"]
    check("account count not reset by move", acct_state["count"] == 3, acct_state["count"])
    check("old device retained", acct_state["devices"]["old"]["retained"] is True)
    check("old device count retained", acct_state["devices"]["old"]["count"] == 3)
    check("new device starts empty", acct_state["devices"]["new"]["count"] == 0)
    check("ticket cannot lift strong freeze",
          report["rejections"] and any(r["code"] == M.REJ_STRONG_FREEZE
                                       for r in report["rejections"]))
    check("ticket not consumed when blocked",
          report["tickets"]["TR"]["status"] == M.TK_ISSUED)
    # and migration back does not lose old count
    payload["events"] += [
        ev(id=9, t=9, type="move", account="erin", **{"from": "new", "to": "old"}),
    ]
    engine2, report2, _ = build(payload)
    check("return move keeps old count",
          report2["accounts"]["erin"]["devices"]["old"]["count"] == 3)


# ---------------------------------------------------------------------------
# 5. ticket semantics: expiry boundary, binding, factors, single use
# ---------------------------------------------------------------------------
def test_ticket_semantics():
    base = [
        ev(id=1, t=1, type="failure", account="fay", device="tab", challenge="a"),
        ev(id=2, t=2, type="failure", account="fay", device="tab", challenge="b"),
    ]
    payload = {
        "accounts": [acct("fay",
                          {"start": 0, "end": 100, "limit": 9},
                          [{"id": "tab", "window": {"start": 0, "end": 90, "limit": 2}}],
                          factors=["otp"])],
        "events": base + [
            ev(id=3, t=3, type="ticket", account="fay", ticket="TE", flow=1, expires_t=5,
               factors=["otp"]),
            # rescue exactly at expiry tick: rejected (half-open)
            ev(id=4, t=5, type="rescue", account="fay", device="tab", ticket="TE",
               factors=["otp"]),
        ],
    }
    engine, report, _ = build(payload)
    rej = [r for r in report["rejections"] if r["event_id"] == 4]
    check("rescue at expiry rejected", rej and rej[0]["code"] == M.REJ_EXPIRED, rej)
    check("expired ticket still issued",
          report["tickets"]["TE"]["status"] == M.TK_ISSUED)

    # factors incomplete: ticket lacks a required factor
    payload2 = {
        "accounts": [acct("gus",
                          {"start": 0, "end": 100, "limit": 9},
                          [{"id": "tab", "window": {"start": 0, "end": 90, "limit": 2}}],
                          factors=["otp", "push"])],
        "events": [
            ev(id=1, t=1, type="failure", account="gus", device="tab", challenge="a"),
            ev(id=2, t=2, type="failure", account="gus", device="tab", challenge="b"),
            ev(id=3, t=3, type="ticket", account="gus", ticket="TF", flow=1, expires_t=50,
               factors=["otp"]),
            ev(id=4, t=4, type="rescue", account="gus", device="tab", ticket="TF",
               factors=["otp"]),
        ],
    }
    engine2, report2, _ = build(payload2)
    rej2 = [r for r in report2["rejections"] if r["event_id"] == 4]
    check("missing factor rejected", rej2 and rej2[0]["code"] == M.REJ_FACTORS, rej2)

    # cross-account binding
    payload3 = {
        "accounts": [
            acct("hal", {"start": 0, "end": 100, "limit": 9},
                 [{"id": "h", "window": {"start": 0, "end": 90, "limit": 2}}]),
            acct("ivy", {"start": 0, "end": 100, "limit": 9},
                 [{"id": "i", "window": {"start": 0, "end": 90, "limit": 2}}],
                 factors=["otp"]),
        ],
        "events": [
            ev(id=1, t=1, type="failure", account="ivy", device="i", challenge="a"),
            ev(id=2, t=2, type="failure", account="ivy", device="i", challenge="b"),
            ev(id=3, t=3, type="ticket", account="ivy", ticket="TH", flow=1, expires_t=50,
               factors=["otp"]),
            ev(id=4, t=4, type="rescue", account="hal", device="h", ticket="TH",
               factors=["otp"]),
        ],
    }
    engine3, report3, _ = build(payload3)
    rej3 = [r for r in report3["rejections"] if r["event_id"] == 4]
    check("cross-account rescue rejected", rej3 and rej3[0]["code"] == M.REJ_BINDING, rej3)
    check("cross-account ticket not consumed",
          report3["tickets"]["TH"]["status"] == M.TK_ISSUED)


# ---------------------------------------------------------------------------
# 6. history snapshot reproducibility
# ---------------------------------------------------------------------------
def test_snapshot_replay():
    payload = {
        "accounts": [
            acct("ann", {"start": 0, "end": 30, "limit": 3},
                 [{"id": "d1", "window": {"start": 0, "end": 20, "limit": 2}},
                  {"id": "d2", "window": {"start": 0, "end": 20, "limit": 2}}],
                 factors=["otp"]),
            acct("ben", {"start": 5, "end": 35, "limit": 2},
                 [{"id": "e1", "window": {"start": 5, "end": 25, "limit": 2}}]),
        ],
        "events": [
            ev(id=1, t=1, type="failure", account="ann", device="d1", challenge="a"),
            ev(id=2, t=2, type="failure", account="ann", device="d1", challenge="b"),
            ev(id=3, t=3, type="challenge", account="ann", device="d1", challenge="c1"),
            ev(id=4, t=4, type="ticket", account="ann", ticket="TS", flow=1, expires_t=15,
               factors=["otp"]),
            ev(id=5, t=5, type="rescue", account="ann", device="d1", ticket="TS",
               factors=["otp"]),
            ev(id=6, t=6, type="move", account="ann", **{"from": "d1", "to": "d2"}),
            ev(id=7, t=7, type="failure", account="ann", device="d2", challenge="c"),
            ev(id=8, t=8, type="failure", account="ann", device="d2", challenge="d"),
            ev(id=9, t=9, type="challenge", account="ann", device="d2", challenge="c2"),
            ev(id=10, t=10, type="failure", account="ben", device="e1", challenge="x"),
            ev(id=11, t=11, type="failure", account="ben", device="e1", challenge="y"),
            ev(id=12, t=12, type="challenge", account="ben", device="e1", challenge="c3"),
        ],
    }
    engine, report, _ = build(payload)
    for tick in sorted({e["t"] for e in payload["events"]}):
        result = M.check_snapshot(engine, tick)
        check("snapshot reproducible at %d" % tick, result["ok"],
              json.dumps(result, indent=2)[:800])


# ---------------------------------------------------------------------------
# 7. limits
# ---------------------------------------------------------------------------
def test_limits():
    def make(n_accounts, n_devices_each, n_events):
        accs = []
        for i in range(n_accounts):
            accs.append(acct("a%d" % i, {"start": 0, "end": 20, "limit": 2},
                             [{"id": "d%d_%d" % (i, j),
                               "window": {"start": 0, "end": 10, "limit": 2}}
                              for j in range(n_devices_each)]))
        events = []
        for k in range(n_events):
            events.append(ev(id=k + 1, t=k, type="challenge", account="a0",
                             device="d0_0", challenge="c%d" % k))
        return {"accounts": accs, "events": events}

    ok = make(5, 1, 24)
    engine, report, _ = M.build(ok, "<limits>")
    check("limits at max accepted", len(report["accounts"]) == 5)

    for label, payload, needle in [
        ("6 accounts", make(6, 1, 1), "at most 5 accounts"),
        ("8 devices", make(1, 8, 1), "at most 7 devices"),
        ("25 events", make(1, 1, 25), "at most 24 events"),
    ]:
        try:
            M.build(payload, "<limits>")
            check("reject " + label, False, "not rejected")
        except M.InputError as exc:
            check("reject " + label, needle in str(exc), str(exc))


# ---------------------------------------------------------------------------
# 8. input validation
# ---------------------------------------------------------------------------
def test_validation():
    good = {
        "accounts": [acct("z", {"start": 0, "end": 10, "limit": 1},
                          [{"id": "d", "window": {"start": 0, "end": 5, "limit": 1}}])],
        "events": [ev(id=1, t=0, type="challenge", account="z", device="d", challenge="c")],
    }
    cases = [
        ("bad window order", lambda p: p["accounts"][0]["window"].update({"end": 0}),
         "start < end"),
        ("span mismatch", lambda p: p["accounts"][0]["window"].update({"span": 99}),
         "span must equal"),
        ("zero limit", lambda p: p["accounts"][0]["window"].update({"limit": 0}),
         "must be >= 1"),
        ("unknown event type", lambda p: p["events"][0].update({"type": "boom"}),
         "unknown type"),
        ("unknown account", lambda p: p["events"][0].update({"account": "nope"}),
         "undeclared account"),
        ("unknown device", lambda p: p["events"][0].update({"device": "nope"}),
         "undeclared device"),
        ("duplicate event id", lambda p: p["events"].append(
            dict(p["events"][0], challenge="c2")), "duplicate event id"),
        ("ticket expires now", lambda p: p["events"].append(
            ev(id=2, t=5, type="ticket", account="z", ticket="T", flow=1,
               expires_t=5, factors=[])), "greater than t"),
        ("empty accounts", lambda p: p.update({"accounts": []}), "must not be empty"),
    ]
    for label, mutate, needle in cases:
        payload = json.loads(json.dumps(good))
        mutate(payload)
        try:
            M.build(payload, "<v>")
            check("validation: " + label, False, "not rejected")
        except M.InputError as exc:
            check("validation: " + label, needle in str(exc), str(exc))


# ---------------------------------------------------------------------------
# 9. determinism + CLI
# ---------------------------------------------------------------------------
def test_determinism_and_cli():
    payload = {
        "accounts": [acct("k", {"start": 0, "end": 30, "limit": 2},
                          [{"id": "d", "window": {"start": 0, "end": 20, "limit": 2}}],
                          factors=["otp"])],
        "events": [
            ev(id=1, t=1, type="failure", account="k", device="d", challenge="a"),
            ev(id=2, t=2, type="failure", account="k", device="d", challenge="b"),
            ev(id=3, t=3, type="ticket", account="k", ticket="T", flow=1, expires_t=10,
               factors=["otp"]),
            ev(id=4, t=4, type="rescue", account="k", device="d", ticket="T", factors=["otp"]),
            ev(id=5, t=5, type="challenge", account="k", device="d", challenge="c"),
        ],
    }
    a = M.build(payload, "<d>")[1]
    b = M.build(payload, "<d>")[1]
    check("deterministic report", M.canonical(a) == M.canonical(b))

    # event input order must not matter
    payload2 = json.loads(json.dumps(payload))
    payload2["events"] = list(reversed(payload2["events"]))
    c = M.build(payload2, "<d>")[1]
    check("order-independent", M.canonical(a) == M.canonical(c))

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "s.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        out = os.path.join(tmp, "out.json")
        proc = subprocess.run(
            [sys.executable, "-B", os.path.join(ROOT, "mfa_rereview.py"),
             path, "--format", "json", "--out", out, "--check-snapshot", "4"],
            capture_output=True, text=True)
        check("cli json exit 0", proc.returncode == 0, proc.stderr)
        data = json.load(open(out, encoding="utf-8"))
        check("cli snapshot ok", data["snapshot_check"]["ok"] is True)
        check("cli evidence present", "ticket_consumption_evidence" in data)

        # bad snapshot tick -> exit 2
        proc2 = subprocess.run(
            [sys.executable, "-B", os.path.join(ROOT, "mfa_rereview.py"),
             path, "--format", "json", "--check-snapshot", "99"],
            capture_output=True, text=True)
        check("cli bad snapshot exit 2", proc2.returncode == 2, proc2.stderr)


# ---------------------------------------------------------------------------
# 10. multi-account isolation
# ---------------------------------------------------------------------------
def test_multi_account_isolation():
    payload = {
        "accounts": [
            acct("p", {"start": 0, "end": 50, "limit": 2},
                 [{"id": "dp", "window": {"start": 0, "end": 40, "limit": 1}}]),
            acct("q", {"start": 0, "end": 50, "limit": 2},
                 [{"id": "dq", "window": {"start": 0, "end": 40, "limit": 1}}]),
        ],
        "events": [
            ev(id=1, t=1, type="failure", account="p", device="dp", challenge="a"),
            ev(id=2, t=2, type="challenge", account="p", device="dp", challenge="cp1"),
            ev(id=3, t=3, type="challenge", account="q", device="dq", challenge="cq1"),
            ev(id=4, t=4, type="failure", account="q", device="dq", challenge="b"),
            ev(id=5, t=5, type="challenge", account="q", device="dq", challenge="cq2"),
        ],
    }
    engine, report, walk = build(payload)
    verdicts = {v["event_id"]: v for v in report["verdicts"]}
    check("p isolated cooldown", verdicts[2]["outcome"] == "cooldown")
    check("q unaffected at t3", verdicts[3]["outcome"] == "allow")
    check("q then waits", verdicts[5]["outcome"] == "cooldown")
    check("no walk for multi-account", walk is None)


# ---------------------------------------------------------------------------
# 11. unfreeze semantics
# ---------------------------------------------------------------------------
def test_unfreeze():
    payload = {
        "accounts": [acct("r", {"start": 0, "end": 50, "limit": 2},
                          [{"id": "dr", "window": {"start": 0, "end": 40, "limit": 9}}])],
        "events": [
            ev(id=1, t=1, type="failure", account="r", device="dr", challenge="a"),
            ev(id=2, t=2, type="failure", account="r", device="dr", challenge="b"),
            ev(id=3, t=3, type="challenge", account="r", device="dr", challenge="c1"),
            ev(id=4, t=4, type="unfreeze", account="r", by="helpdesk:sam"),
            ev(id=5, t=5, type="challenge", account="r", device="dr", challenge="c2"),
            ev(id=6, t=6, type="failure", account="r", device="dr", challenge="c"),
            ev(id=7, t=7, type="challenge", account="r", device="dr", challenge="c3"),
        ],
    }
    engine, report, walk = build(payload)
    verdicts = {v["event_id"]: v for v in report["verdicts"]}
    check("frozen before unfreeze", verdicts[3]["outcome"] == "cooldown")
    check("allowed after unfreeze", verdicts[5]["outcome"] == "allow")
    check("re-freeze on later failure", verdicts[7]["outcome"] == "cooldown")
    check("new trip recorded",
          report["accounts"]["r"]["strong_freeze"]["trip_count"] == 2,
          report["accounts"]["r"]["strong_freeze"])

    # unfreeze without freeze is rejected
    payload2 = {
        "accounts": [acct("s", {"start": 0, "end": 50, "limit": 3},
                          [{"id": "ds", "window": {"start": 0, "end": 40, "limit": 9}}])],
        "events": [ev(id=1, t=1, type="unfreeze", account="s", by="helpdesk:x")],
    }
    engine2, report2, _ = build(payload2)
    check("unfreeze without freeze rejected",
          report2["rejections"] and report2["rejections"][0]["code"] == "account_not_frozen")


# ---------------------------------------------------------------------------
# 12. success de-duplication scope
# ---------------------------------------------------------------------------
def test_success_dedup_scope():
    payload = {
        "accounts": [acct("zoe", {"start": 0, "end": 50, "limit": 3},
                          [{"id": "dz", "window": {"start": 0, "end": 40, "limit": 9}}])],
        "events": [
            # challenge X fails twice, Y fails once
            ev(id=1, t=1, type="failure", account="zoe", device="dz", challenge="X"),
            ev(id=2, t=2, type="failure", account="zoe", device="dz", challenge="X"),
            ev(id=3, t=3, type="failure", account="zoe", device="dz", challenge="Y"),
            ev(id=4, t=4, type="challenge", account="zoe", device="dz", challenge="before"),
            # success on X collapses X's duplicates only
            ev(id=5, t=5, type="success", account="zoe", device="dz", challenge="X"),
            ev(id=6, t=6, type="challenge", account="zoe", device="dz", challenge="after"),
            # a duplicate success on X is dropped
            ev(id=7, t=7, type="success", account="zoe", device="dz", challenge="X"),
        ],
    }
    engine, report, walk = build(payload)
    rows = {r["tick"]: r for r in walk}
    verdicts = {v["event_id"]: v for v in report["verdicts"]}
    check("before dedup counts 3", verdicts[4]["counts"]["account"]["count"] == 3,
          verdicts[4]["counts"])
    check("after success counts 2 (X dup removed, Y kept)",
          verdicts[6]["counts"]["account"]["count"] == 2, verdicts[6]["counts"])
    acct_state = report["accounts"]["zoe"]
    check("kept X survivor", 1 in acct_state["counted_event_ids"], acct_state)
    check("dropped X duplicate", 2 not in acct_state["counted_event_ids"], acct_state)
    check("other challenge Y untouched", 3 in acct_state["counted_event_ids"], acct_state)
    dedup = [d for d in acct_state["dedup"] if d["removed_failure_event_ids"]]
    check("dedup evidence recorded", dedup and dedup[0]["removed_failure_event_ids"] == [2],
          dedup)
    dups = [d for d in acct_state["dedup"] if d["duplicate"]]
    check("duplicate success evidence", dups and dups[0]["kept_event_id"] == 5, dups)

    # A success must NOT un-freeze an account whose freeze already fired.
    payload2 = {
        "accounts": [acct("yan", {"start": 0, "end": 50, "limit": 2},
                          [{"id": "dy", "window": {"start": 0, "end": 40, "limit": 9}}])],
        "events": [
            ev(id=1, t=1, type="failure", account="yan", device="dy", challenge="X"),
            ev(id=2, t=2, type="failure", account="yan", device="dy", challenge="X"),
            ev(id=3, t=3, type="failure", account="yan", device="dy", challenge="Y"),
            ev(id=4, t=4, type="challenge", account="yan", device="dy", challenge="c1"),
            ev(id=5, t=5, type="success", account="yan", device="dy", challenge="X"),
            ev(id=6, t=6, type="challenge", account="yan", device="dy", challenge="c2"),
        ],
    }
    engine2, report2, walk2 = build(payload2)
    verdicts2 = {v["event_id"]: v for v in report2["verdicts"]}
    check("success does not un-freeze", verdicts2[6]["outcome"] == "cooldown",
          verdicts2[6])
    check("freeze still active", report2["accounts"]["yan"]["strong_freeze"]["active"])

    # dedup must survive snapshot replay
    for tick in (3, 5, 7):
        result = M.check_snapshot(engine, tick)
        check("dedup snapshot replay at %d" % tick, result["ok"],
              json.dumps(result, indent=2)[:600])


# ---------------------------------------------------------------------------
# 13. ticket cannot bypass a strong freeze, even via a device move
# ---------------------------------------------------------------------------
def test_ticket_vs_strong_freeze():
    payload = {
        "accounts": [acct("mia", {"start": 0, "end": 60, "limit": 2},
                          [{"id": "m1", "window": {"start": 0, "end": 50, "limit": 9}},
                           {"id": "m2", "window": {"start": 0, "end": 50, "limit": 9}}],
                          factors=["otp"])],
        "events": [
            ev(id=1, t=1, type="failure", account="mia", device="m1", challenge="a"),
            ev(id=2, t=2, type="failure", account="mia", device="m1", challenge="b"),
            ev(id=3, t=3, type="ticket", account="mia", ticket="TM", flow=1, expires_t=40,
               factors=["otp"]),
            # ticket alone cannot lift the strong freeze
            ev(id=4, t=4, type="rescue", account="mia", device="m1", ticket="TM", factors=["otp"]),
            # moving device does not escape it either
            ev(id=5, t=5, type="move", account="mia", **{"from": "m1", "to": "m2"}),
            ev(id=6, t=6, type="rescue", account="mia", device="m2", ticket="TM", factors=["otp"]),
            ev(id=7, t=7, type="challenge", account="mia", device="m2", challenge="c1"),
            ev(id=8, t=8, type="unfreeze", account="mia", by="helpdesk:lee"),
            ev(id=9, t=9, type="challenge", account="mia", device="m2", challenge="c2"),
        ],
    }
    engine, report, _ = build(payload)
    verdicts = {v["event_id"]: v for v in report["verdicts"]}
    check("ticket refused under strong freeze",
          report["tickets"]["TM"]["status"] == M.TK_ISSUED, report["tickets"]["TM"])
    check("both rescues rejected for freeze",
          len([r for r in report["rejections"]
               if r["code"] == M.REJ_STRONG_FREEZE]) == 2, report["rejections"])
    check("challenge after move still frozen", verdicts[7]["outcome"] == "cooldown")
    check("challenge after unfreeze allowed", verdicts[9]["outcome"] == "allow",
          verdicts[9])
    # the ticket is still live, so it could now lift a device wait if one existed
    check("ticket survives untouched", report["tickets"]["TM"]["status"] == M.TK_ISSUED)


# ---------------------------------------------------------------------------
# 14. custody edge cases: foreign revoke, no-op move
# ---------------------------------------------------------------------------
def test_custody_edges():
    payload = {
        "accounts": [
            acct("nel", {"start": 0, "end": 50, "limit": 5},
                 [{"id": "n1", "window": {"start": 0, "end": 40, "limit": 2}}],
                 factors=["otp"]),
            acct("oma", {"start": 0, "end": 50, "limit": 5},
                 [{"id": "o1", "window": {"start": 0, "end": 40, "limit": 2}}],
                 factors=["otp"]),
        ],
        "events": [
            ev(id=1, t=1, type="failure", account="nel", device="n1", challenge="a"),
            ev(id=2, t=2, type="failure", account="nel", device="n1", challenge="b"),
            ev(id=3, t=3, type="ticket", account="nel", ticket="TN", flow=1, expires_t=30,
               factors=["otp"]),
            # a different account must not be able to revoke nel's ticket
            ev(id=4, t=4, type="revoke", account="oma", ticket="TN"),
            # no-op move leaves everything untouched
            ev(id=5, t=5, type="move", account="nel", **{"from": "n1", "to": "n1"}),
            ev(id=6, t=6, type="rescue", account="nel", device="n1", ticket="TN",
               factors=["otp"]),
            ev(id=7, t=7, type="challenge", account="nel", device="n1", challenge="c1"),
        ],
    }
    engine, report, walk = build(payload)
    verdicts = {v["event_id"]: v for v in report["verdicts"]}
    foreign = [r for r in report["rejections"] if r["event_id"] == 4]
    check("foreign revoke rejected", foreign and foreign[0]["code"] == M.REJ_BINDING,
          foreign)
    nel = report["accounts"]["nel"]
    check("ticket survived foreign revoke",
          report["tickets"]["TN"]["status"] == M.TK_CONSUMED,
          report["tickets"]["TN"])
    check("no-op move does not bump generation", nel["move_generation"] == 0,
          nel["move_generation"])
    check("no-op move keeps device current", nel["current_device"] == "n1")
    check("no-op move does not retain device",
          nel["devices"]["n1"]["retained"] is False, nel["devices"]["n1"])
    check("no-op move keeps count", nel["devices"]["n1"]["count"] == 2)
    check("rescue after no-op move lifts wait", verdicts[7]["outcome"] == "allow",
          verdicts[7])
    for tick in (4, 5, 6):
        result = M.check_snapshot(engine, tick)
        check("custody edge snapshot at %d" % tick, result["ok"])


def main():
    tests = [
        test_tick_walk_reference,
        test_boundary_exclusion,
        test_same_tick_grab,
        test_migration_keeps_account_freeze,
        test_ticket_semantics,
        test_snapshot_replay,
        test_limits,
        test_validation,
        test_determinism_and_cli,
        test_multi_account_isolation,
        test_unfreeze,
        test_success_dedup_scope,
        test_ticket_vs_strong_freeze,
        test_custody_edges,
    ]
    for test in tests:
        try:
            test()
        except Exception as exc:  # noqa: BLE001 - test harness
            import traceback
            traceback.print_exc()
            FAIL.append(test.__name__ + " (exception)")
    print()
    print("passed: %d   failed: %d" % (len(PASS), len(FAIL)))
    if FAIL:
        for name in FAIL:
            print("  FAILED:", name)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
