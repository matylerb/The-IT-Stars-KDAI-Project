"""Tests for the forward-chaining severity rule engine (reasoning/rule_engine.py)."""
import json

import pytest

from detection.rule_engine import RuleEngine


def ev(eid, attack, severity, ip="10.0.0.99", t="52:00", compromise=False):
    return {"event_id": eid, "attack_type": attack, "severity": severity, "src_ip": ip,
            "window_start": f"2026-11-18T00:{t}+00:00", "possible_compromise": compromise}


def rules_fired(trace):
    return [line.split(":")[0] for line in trace]


@pytest.fixture
def engine():
    return RuleEngine.load()


# ---------- loading ----------
def test_default_rule_base_loads(engine):
    assert [r.id for r in engine.rules] == ["R0", "R1", "R2", "R3", "R4"]
    assert engine.severity_order == ["low", "medium", "high", "critical"]


# ---------- R0: starting fact ----------
def test_r0_detector_severity_is_the_starting_point(engine):
    sev, trace = engine.assess(ev("e1", "dir_scan", "medium"), [])
    assert sev == "medium"
    assert rules_fired(trace) == ["R0"]


# ---------- R1 ----------
def test_r1_fires_on_success_after_failures(engine):
    sev, trace = engine.assess(ev("e1", "brute_force", "high", compromise=True), [])
    assert sev == "critical"
    assert "R1" in rules_fired(trace)


def test_r1_does_not_fire_without_success(engine):
    sev, trace = engine.assess(ev("e1", "brute_force", "high"), [])
    assert sev == "high"
    assert "R1" not in rules_fired(trace)


def test_r1_still_explains_when_detector_already_said_critical(engine):
    sev, trace = engine.assess(ev("e1", "brute_force", "critical", compromise=True), [])
    assert sev == "critical"
    assert rules_fired(trace) == ["R0", "R1"]


# ---------- R2 + R3 ----------
def test_r2_r3_scan_then_sqli_same_ip_is_critical(engine):
    engine.assess(ev("scan", "dir_scan", "medium", t="52:00"), [])
    sev, trace = engine.assess(ev("sqli", "sqli", "high", t="53:00"), [])
    assert sev == "critical"
    assert rules_fired(trace) == ["R0", "R2", "R3"]


def test_r2_needs_same_ip(engine):
    engine.assess(ev("scan", "dir_scan", "medium", ip="1.1.1.1"), [])
    sev, trace = engine.assess(ev("sqli", "sqli", "high", ip="2.2.2.2", t="53:00"), [])
    assert sev == "high"
    assert "R2" not in rules_fired(trace)


def test_r2_needs_scan_before_sqli(engine):
    engine.assess(ev("sqli", "sqli", "high", t="52:00"), [])
    sev, trace = engine.assess(ev("scan", "dir_scan", "medium", t="53:00"), [])
    assert sev == "medium"
    assert "R2" not in rules_fired(trace)


def test_r2_forgets_scans_older_than_memory_window():
    engine = RuleEngine.load(memory_s=60)
    engine.assess(ev("scan", "dir_scan", "medium", t="50:00"), [])
    sev, trace = engine.assess(ev("sqli", "sqli", "high", t="53:00"), [])   # 3 min later
    assert sev == "high" and "R2" not in rules_fired(trace)


def test_r3_only_through_chain(engine):
    sev, trace = engine.assess(ev("sqli", "sqli", "high"), [])
    assert sev == "high" and "R3" not in rules_fired(trace)


# ---------- R4 ----------
def test_r4_confirmed_attacker_raises_to_high(engine):
    sev, trace = engine.assess(ev("e1", "dir_scan", "medium"), ["dir_scan"])
    assert sev == "high"
    assert rules_fired(trace) == ["R0", "R4"]
    assert "10.0.0.99" in trace[-1]


def test_r4_does_not_fire_for_unknown_ip(engine):
    sev, trace = engine.assess(ev("e1", "dir_scan", "medium"), [])
    assert sev == "medium" and "R4" not in rules_fired(trace)


# ---------- conflict resolution ----------
def test_highest_severity_wins_r4_never_lowers(engine):
    # R1 says critical, R4 says high: critical wins
    sev, trace = engine.assess(ev("e1", "brute_force", "high", compromise=True), ["brute_force"])
    assert sev == "critical"
    assert set(rules_fired(trace)) == {"R0", "R1", "R4"}


def test_all_rules_together(engine):
    engine.assess(ev("scan", "dir_scan", "medium", t="52:00"), [])
    sev, trace = engine.assess(ev("sqli", "sqli", "high", t="53:00"), ["dir_scan"])
    assert sev == "critical"
    assert rules_fired(trace) == ["R0", "R2", "R3", "R4"]   # rule-base order; R3 uses R2's new fact


# ---------- explanation ----------
def test_trace_lines_are_plain_english(engine):
    _, trace = engine.assess(ev("e1", "brute_force", "high", compromise=True), [])
    assert any(line.startswith("R1: a login succeeded") and line.endswith("critical")
               for line in trace)
    assert all("{?" not in line for line in trace)       # no unfilled template


def test_firings_carry_proof_triples(engine):
    a = engine.assess_detailed(ev("e1", "brute_force", "high", compromise=True), [])
    r1 = next(f for f in a.firings if f.rule == "R1")
    assert "(e1, attack, brute_force)" in r1.proof
    assert "(e1, successAfterFail, true)" in r1.proof
    assert r1.conclusion == ("e1", "severity", "critical")


# ---------- fixed point ----------
def test_nothing_new_after_fixed_point(engine):
    engine.assess(ev("scan", "dir_scan", "medium", t="52:00"), [])
    kb = engine._facts(ev("sqli", "sqli", "high", t="53:00"),
                       engine._recall("10.0.0.99", ev("sqli", "sqli", "high", t="53:00")),
                       ["dir_scan"])
    firings, passes = engine.infer(kb)
    assert firings and passes >= 2               # R3 needs R2's conclusion: a second pass
    before = set(kb.triples)
    engine.infer(kb)                             # run again from the fixed point
    assert set(kb.triples) == before             # no new facts


def test_reaches_fixed_point_in_few_passes(engine):
    a = engine.assess_detailed(ev("e1", "dir_scan", "medium"), [])
    assert a.passes <= 4


# ---------- rules are data ----------
def test_editing_the_json_changes_the_reasoning(tmp_path):
    with open(RuleEngine.load.__defaults__[0]) as f:
        data = json.load(f)
    data["rules"] = [r for r in data["rules"] if r["id"] != "R2"]      # delete R2
    p = tmp_path / "rules.json"
    p.write_text(json.dumps(data))
    engine = RuleEngine.load(p)
    engine.assess(ev("scan", "dir_scan", "medium", t="52:00"), [])
    sev, trace = engine.assess(ev("sqli", "sqli", "high", t="53:00"), [])
    assert sev == "high" and "R2" not in rules_fired(trace)


@pytest.mark.parametrize("bad, message", [
    ({"id": "X", "if": [["?e", "attack", "sqli"]], "then": ["?e", "severity", "?nope"]}, "unbound"),
    ({"id": "X", "if": [["?e", "attack", "sqli"]], "then": ["?e", "severity", "extreme"]}, "unknown severity"),
    ({"id": "X", "if": [], "then": ["?e", "severity", "high"]}, "at least one condition"),
    ({"id": "R0", "if": [["?e", "attack", "sqli"]], "then": ["?e", "severity", "high"]}, "duplicate"),
])
def test_bad_rule_base_is_rejected(tmp_path, bad, message):
    with open(RuleEngine.load.__defaults__[0]) as f:
        data = json.load(f)
    data["rules"].append(bad)
    p = tmp_path / "rules.json"
    p.write_text(json.dumps(data))
    with pytest.raises(ValueError, match=message):
        RuleEngine.load(p)


# ---------- works on real detector output ----------
def test_real_detector_events():
    from detection.detector import Detector
    from urllib.parse import quote

    def line(ip, path, status=200, method="GET", query="", t="00"):
        return json.dumps({"ts": f"2026-11-18T01:{t}+00:00", "ip": ip, "method": method,
                           "path": path, "query": query, "status": status, "user_agent": "x",
                           "request_time": 0.01, "body": ""})

    det, engine = Detector(), RuleEngine.load()
    lines = [line("10.0.0.99", p, t=f"00:{i:02d}") for i, p in
             enumerate(["/admin", "/backup", "/config", "/debug", "/staging", "/.git"])]
    lines.append(line("10.0.0.99", "/rest/products/search",
                      query="q=" + quote("test' AND 1=1--"), status=500, t="01:30"))
    results = []
    for ln in lines:
        for e in det.process_line(ln):
            results.append((e.attack_type,) + engine.assess(e.to_dict(), []))
    assert [r[0] for r in results] == ["dir_scan", "sqli"]
    assert results[0][1] == "medium"
    assert results[1][1] == "critical" and "R3" in rules_fired(results[1][2])