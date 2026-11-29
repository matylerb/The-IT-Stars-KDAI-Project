"""
Severity rule engine: forward chaining over a rule base stored as data (Lectures 7-8).

    from reasoning.rule_engine import RuleEngine
    engine = RuleEngine.load()                                  # data/rules.json
    severity, trace = engine.assess(event, known_attacker)
    #   event          = DetectionEvent dict (ev.to_dict())
    #   known_attacker = knowledge["known_attacker"], e.g. ["brute_force"] or []
    #   severity       = "low" | "medium" | "high" | "critical"
    #   trace          = plain-English strings, one per fired rule

How it works
------------
1. Facts. The event, plus the earlier events remembered for the same IP, are
   turned into (subject, predicate, object) triples in a TripleStore, the same
   representation as Ivan's knowledge graph:

       (ev-1, attack, dir_scan)        (ev-1, sameIp, ev-2)
       (ev-2, attack, sqli)            (ev-1, before, ev-2)
       (ev-2, detectedSeverity, high)  (10.0.0.70, confirmedAttacker, true)

2. Rules. Each rule in data/rules.json is IF <patterns> THEN <triple>, with
   ?variables (e.g. R1: ?e attack brute_force AND ?e successAfterFail true
   THEN ?e severity critical). Changing the reasoning means editing the JSON,
   not this code.

3. Forward chaining. Every rule is matched against the facts (TripleStore.query
   does the joins). Each new conclusion is added as a fact, so one rule can
   trigger another (R2 derives partOf attackChain, then R3 makes it critical).
   This repeats until a full pass fires no new rule instantiation: the fixed point.

4. Conflict resolution. An event can end up with several severity facts
   (R0 says medium, R4 says high). The highest one wins (proposal section 5).

5. Explanation. Every rule that fires is recorded as a Firing: which rule, the
   variable bindings, the conclusion and the facts that proved it. assess()
   turns these into the plain-English trace; assess_detailed() returns them whole.
"""
from __future__ import annotations

import json
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from knowledge.triple_store import TripleStore, is_var

DEFAULT_RULES = Path(__file__).resolve().parents[2] / "data" / "rules.json"

Pattern = Tuple[str, str, str]


@dataclass(frozen=True)
class Rule:
    """IF all patterns match THEN add the conclusion triple."""
    id: str
    name: str
    conditions: Tuple[Pattern, ...]
    conclusion: Pattern
    explain: str            # template for the trace, e.g. "{?ip} was confirmed ... -> high"
    why: str = ""           # one-line justification (for the report / LLM)


@dataclass
class Firing:
    """One rule firing: the explanation record (cf. Prune in response/csp.py)."""
    rule: str
    bindings: Dict[str, str]
    conclusion: Pattern
    proof: List[str]        # the triples that matched the rule's conditions
    text: str               # plain-English line for the trace


@dataclass
class Assessment:
    severity: str
    trace: List[str]
    firings: List[Firing] = field(default_factory=list)
    facts: int = 0          # size of the fact base at the fixed point
    passes: int = 0         # forward-chaining passes until nothing new was added


class RuleEngine:
    def __init__(self, rules: Sequence[Rule], severity_order: Sequence[str],
                 memory_s: int = 3600, memory_per_ip: int = 50):
        self.rules = list(rules)
        self.severity_order = list(severity_order)
        self.rank = {s: i for i, s in enumerate(self.severity_order)}
        self.memory = timedelta(seconds=memory_s)
        self.memory_per_ip = memory_per_ip
        self._seen: Dict[str, List[dict]] = defaultdict(list)    # ip -> earlier events
        self._lock = threading.Lock()
        self._validate()

    # ---------- loading ----------
    @classmethod
    def load(cls, path=DEFAULT_RULES, **kwargs) -> "RuleEngine":
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        rules = [
            Rule(id=r["id"], name=r.get("name", r["id"]),
                 conditions=tuple(tuple(c) for c in r["if"]),
                 conclusion=tuple(r["then"]),
                 explain=r.get("explain", r.get("name", r["id"])),
                 why=r.get("why", ""))
            for r in data["rules"]
        ]
        return cls(rules, data["severity_order"], **kwargs)

    def _validate(self) -> None:
        ids = [r.id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError(f"duplicate rule ids in rule base: {ids}")
        for r in self.rules:
            if not r.conditions:
                raise ValueError(f"{r.id}: a rule needs at least one condition")
            for pat in r.conditions + (r.conclusion,):
                if len(pat) != 3:
                    raise ValueError(f"{r.id}: patterns must be (subject, predicate, object): {pat}")
            # range restriction: every variable in THEN must be bound by IF
            bound = {t for c in r.conditions for t in c if is_var(t)}
            unbound = {t for t in r.conclusion if is_var(t)} - bound
            if unbound:
                raise ValueError(f"{r.id}: conclusion uses unbound variables {sorted(unbound)}")
            s, p, o = r.conclusion
            if p == "severity" and not is_var(o) and o not in self.rank:
                raise ValueError(f"{r.id}: unknown severity {o!r}")

    # ---------- facts ----------
    @staticmethod
    def _time(event: dict) -> Optional[datetime]:
        ts = event.get("window_start") or event.get("window_end")
        try:
            return datetime.fromisoformat(ts) if ts else None
        except ValueError:
            return None

    def _facts(self, event: dict, earlier: List[dict], known_attacker) -> TripleStore:
        kb = TripleStore()
        ip = event.get("src_ip", "")
        for ev in earlier + [event]:
            e = ev["event_id"]
            kb.add(e, "attack", ev["attack_type"])
            kb.add(e, "detectedSeverity", ev.get("severity", "low"))
            if ip:
                kb.add(e, "srcIp", ip)
            if ev.get("possible_compromise"):
                kb.add(e, "successAfterFail", "true")
        # relations between this event and the remembered ones (all share its IP)
        for prev in earlier:
            kb.add(prev["event_id"], "sameIp", event["event_id"])
            kb.add(event["event_id"], "sameIp", prev["event_id"])
            kb.add(prev["event_id"], "before", event["event_id"])
        # knowledge from the graph: a human confirmed this IP as hostile
        if ip and known_attacker:
            kb.add(ip, "confirmedAttacker", "true")
        return kb

    # ---------- forward chaining ----------
    def infer(self, kb: TripleStore) -> Tuple[List[Firing], int]:
        """Fire rules until a full pass fires nothing new (the fixed point).

        Each rule instantiation (rule + variable bindings) fires once
        (refractoriness), so a rule is recorded in the trace even when another
        rule already reached the same conclusion: R1 still explains why a
        compromised login is critical when the detector also said critical.
        Returns (firings in the order they happened, number of passes)."""
        firings: List[Firing] = []
        fired = set()          # refractoriness: each rule instantiation fires once
        passes = 0
        while True:
            passes += 1
            new_this_pass = 0
            for rule in self.rules:
                for answer in kb.query(list(rule.conditions)):
                    bindings = {k: v for k, v in answer.items() if k != "_triples"}
                    key = (rule.id, tuple(sorted(bindings.items())))
                    if key in fired:
                        continue
                    fired.add(key)
                    new_this_pass += 1
                    head = tuple(answer.get(t, t) if is_var(t) else t for t in rule.conclusion)
                    kb.add(*head)          # no-op if another rule already concluded it
                    firings.append(Firing(
                        rule=rule.id,
                        bindings=bindings,
                        conclusion=head,
                        proof=[str(t) for t in answer["_triples"]],
                        text="",
                    ))
            if new_this_pass == 0:
                return firings, passes

    # ---------- public API ----------
    def assess_detailed(self, event: dict, known_attacker=None, remember: bool = True) -> Assessment:
        ip = event.get("src_ip", "")
        with self._lock:
            earlier = self._recall(ip, event)
            kb = self._facts(event, earlier, known_attacker or [])
            firings, passes = self.infer(kb)

            me = event["event_id"]
            mine = [f for f in firings if f.conclusion[0] == me]
            severities = [t.o for t in kb.match(s=me, p="severity") if t.o in self.rank]
            severity = max(severities, key=self.rank.get) if severities \
                else event.get("severity", "low")

            extra = {"?ip": ip, "?attack": event.get("attack_type", "event")}
            rules = {r.id: r for r in self.rules}
            for f in mine:
                text = rules[f.rule].explain
                for k, v in {**extra, **f.bindings}.items():
                    text = text.replace("{" + k + "}", str(v))
                f.text = f"{f.rule}: {text}"

            if remember:
                self._remember(ip, event)
        return Assessment(severity=severity, trace=[f.text for f in mine],
                          firings=mine, facts=len(kb), passes=passes)

    def assess(self, event: dict, known_attacker=None) -> Tuple[str, List[str]]:
        """Severity and plain-English trace for one DetectionEvent dict."""
        a = self.assess_detailed(event, known_attacker)
        return a.severity, a.trace

    # ---------- memory of earlier events per IP ----------
    def _recall(self, ip: str, event: dict) -> List[dict]:
        now = self._time(event)
        kept = []
        for prev in self._seen.get(ip, []):
            if prev["event_id"] == event["event_id"]:
                continue
            t = self._time(prev)
            if now and t and now - t > self.memory:
                continue                            # too old to be the same campaign
            kept.append(prev)
        self._seen[ip] = kept
        return list(kept)

    def _remember(self, ip: str, event: dict) -> None:
        keep = ("event_id", "attack_type", "severity", "window_start",
                "window_end", "possible_compromise")
        self._seen[ip].append({k: event.get(k) for k in keep})
        del self._seen[ip][:-self.memory_per_ip]

    def forget(self) -> None:
        """Clear remembered events (e.g. between test runs or replays)."""
        with self._lock:
            self._seen.clear()


if __name__ == "__main__":
    # Run from repo root:  PYTHONPATH=src python -m reasoning.rule_engine
    engine = RuleEngine.load()
    print(f"{len(engine.rules)} rules loaded: " + ", ".join(r.id for r in engine.rules))

    def ev(eid, attack, sev, ip, t, compromise=False):
        return {"event_id": eid, "attack_type": attack, "severity": sev, "src_ip": ip,
                "window_start": f"2026-11-18T00:{t}+00:00", "possible_compromise": compromise}

    demo = [
        ("brute force, then a successful login (R1)",
         [ev("bf-1", "brute_force", "high", "10.0.0.60", "51:29"),
          ev("bf-2", "brute_force", "critical", "10.0.0.60", "51:33", compromise=True)], []),
        ("directory scan, then SQL injection from the same IP (R2, R3)",
         [ev("ds-1", "dir_scan", "medium", "10.0.0.99", "52:00"),
          ev("sq-1", "sqli", "high", "10.0.0.99", "53:10")], []),
        ("directory scan from an IP a human already confirmed (R4)",
         [ev("ds-2", "dir_scan", "medium", "10.0.0.70", "54:00")], ["dir_scan"]),
    ]
    for title, events, known in demo:
        print(f"\n== {title}")
        for e in events:
            sev, trace = engine.assess(e, known)
            print(f"  {e['event_id']} ({e['attack_type']}, detector said {e['severity']}) -> {sev}")
            for line in trace:
                print(f"     {line}")
