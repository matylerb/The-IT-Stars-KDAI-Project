# Report: Knowledge-Driven Cybersecurity Incident Advisor

*Outline: each section is written by the person named.*

## 1. Problem and formulation (everyone)
AIMA formulation: state, actions, transition model, goal test, knowledge representation, reasoning.

## 2. Knowledge graph (Ivan)
**Ontology.** The ontology is in `data/kg/ontology.csv`. It has 7 classes: `AttackPattern`, `Technique` (MITRE ATT&CK), `WeaknessCategory` (OWASP Top 10 2021), `Mitigation`, `ResponseAction`, `ResponseSlot` and `Attacker`. It also has 10 properties, each with a domain and a range. For example, `mapsTo` goes from an attack to a technique, and `implementedBy` goes from a mitigation to a response action.

**Triples.** The facts are 179 triples in `data/kg/facts.csv`: the 4 attack types the detector reports, 6 ATT&CK techniques, 3 OWASP categories, 12 mitigations and 4 response actions. Every mitigation has a source link to ATT&CK or an OWASP cheat sheet. The knowledge is kept in a CSV separate from the code, so it can be edited and reviewed without changing any Python (Lecture 8). When the graph loads, every fact is checked against the ontology. A typo like `T1110.01`, or an action used where an attack should be, stops it from loading.

**Queries.** `triple_store.py` matches patterns with `?variables` across triples, similar to a small SPARQL query. Along with each answer, it returns the triples that matched.

**Graph rules K1-K4.** Mitigations are not stored on the attack. They are found by four rules:

| Rule | Pattern |
|---|---|
| K1 | `(?a, mitigatedBy, ?m)` |
| K2 | `(?a, mapsTo, ?t) ∧ (?t, mitigatedBy, ?m)` |
| K3 | `(?a, mapsTo, ?t) ∧ (?t, subTechniqueOf, ?p) ∧ (?p, mitigatedBy, ?m)` |
| K4 | `(?a, classifiedAs, ?w) ∧ (?w, mitigatedBy, ?m)` |

K3 is inheritance. `T1110.001` (Password Guessing) has no mitigations of its own, so it gets them from its parent `T1110` (Brute Force), like a subclass inheriting from its superclass in Lecture 8. ATT&CK itself lists mitigations at the technique level, so this keeps the graph close to the source. An action is offered to the CSP only if one of the found mitigations is `implementedBy` it, and `actsOn` says which slot it goes in.

**Proof paths.** Each mitigation and action comes with the triples that prove it, for example:

`(brute_force, mapsTo, T1110.001)` → `(T1110.001, subTechniqueOf, T1110)` → `(T1110, mitigatedBy, account_lockout)` → `(account_lockout, implementedBy, rate_limit_login)`

The "Why these actions" lines in the alerts are built from these paths. `justify(attack, action)` returns `None` for any action the graph does not support, and both the grounding check and the scenario evaluation use it.

**Open world.** If there is no path, the answer is "unknown", not "nothing helps". An attack type the graph has no facts about gets no suggestions, so nothing is made up.

**Feedback facts.** When someone confirms an alert in Telegram, the graph gets two new facts: `(ip, type, Attacker)` and `(ip, confirmedAttackerOf, attack)`. Only the latest verdict for each event counts. With rule R4 (§3), this raises the next alert from that IP to high, and the CSP can then offer Block IP.

**Why it is more than a lookup table.** The mitigations and actions are derived by rules, not written next to each attack. Changing one line in `facts.csv` changes the buttons in the alert without any code change (scene 2 of `python -m knowledge.demo`). Confirmed attackers also become new facts, and these change the severity and so the actions offered.

**Testing.** 47 tests cover the triple store, the ontology check (including facts that are broken on purpose), each of K1-K4 and its path, the open-world case, the feedback facts, and the detector plus graph on the labelled dataset.

## 3. Detection and rule engine (Cillian)
Detector rules and windows. Rule base R1–R4, forward chaining, conflict resolution (highest severity), explanation trace. Why each rule is justified.

## 4. Response selection, LLM and alerts (Tyler)
**Response selection as a CSP.** Picking which actions to offer is a constraint satisfaction problem (Lecture 5). The variables are three response slots, network, account and application, plus severity, which has a single fixed value so that a constraint can refer to it. Each slot's domain is the set of actions the knowledge graph finds for the attack, plus `none`. If the graph knows nothing about an attack, it gets no actions (open world, §2). There are four constraints:

- **C1 (unary):** never block an allowlisted IP.
- **C2 (binary, network and severity):** Block IP only at high or critical.
- **C3 (global):** at least one slot must not be `none`.
- **C4 (unary):** if the account looks compromised, the account slot can't be `none`.

**Solver.** Node consistency removes values that break a unary constraint before the search starts. The search itself is backtracking with forward checking after each assignment. It picks the next variable with MRV, using the degree heuristic as a tie-break, and orders values with LCV. We need every solution, not just the first, because the buttons in the alert are all the actions that appear in any solution. So the heuristics never change which buttons appear, only how much work it takes to find them. On the directory scan, the search drops from 11 nodes and 4 backtracks to 4 nodes and none.

**Explanations.** Every value the solver removes is recorded along with the constraint that removed it. Together with the graph's proof paths, this gives each alert a "why" and a "why not". For example, a medium directory scan says Block IP wasn't offered because of C2.

**LLM phrasing.** The LLM (`gpt-oss-120b` via Groq) only writes the alert. It doesn't decide anything (hybrid AI, Lecture 8). It gets a fixed list of ten facts, such as the severity, the techniques and the approved actions. It never sees the attacker's raw requests, because those could contain a prompt injection. A grounding check then compares the reply with the facts: the actions must match exactly, every IP, ATT&CK ID and OWASP code must be one we gave it, and it must state the severity we gave it. If the check fails, or the API is down, the alert uses a template built from the same facts instead.

**Telegram, human in the loop.** The alert arrives in Telegram with one button for each approved action. Nothing runs on its own. When the owner taps a button, the bot checks that the tap came from the right chat, that the alert is still pending, and that the action was one the CSP allowed. Then it runs the action as a dry run: Block IP writes an nginx deny rule to a file instead of applying it. A "confirmed" verdict becomes a fact in the graph (§2), so rule R4 (§3) raises the next alert from that IP to high, and Block IP becomes available.

**Agent.** `src/agent/main.py` connects everything: it reads the nginx log (perception), passes detections through the rules and the CSP (reasoning), and sends the alert (action). The log reader and the alert handler run on separate threads, so a slow LLM reply never holds up detection.

**Testing.** 61 tests cover the CSP and each constraint, the selector on every attack type and with the allowlist, the grounding check (including replies that are wrong on purpose), the template fallback, the Telegram checks, and the agent end to end. More detail is in `src/response/README.md`.

## 5. Environment, data, feedback and evaluation (Illya)

**Environment.** The target is OWASP Juice Shop behind nginx, run locally with Docker Compose (`docker-compose.yml`, `nginx/nginx.conf`). nginx writes a one-line JSON access log — the single contract between the site and the agent. Because the detector, replay tool and evaluation all read the same record format, a replayed attack and a live attack are indistinguishable to the rest of the pipeline. Secrets live in `.env` (git-ignored); `.env.example` documents them.

**Data and labelling.** Attacks were recorded with our own scripts (`src/attacks/`) and sqlmap; benign traffic was generated with Locust. `src/dataset/label_logs.py` joins every line against `data/ground_truth.jsonl` by IP and timestamp window to produce `data/labelled_dataset.jsonl` (968 requests: 719 benign, 249 attack). Labelling is by ground-truth window, not by re-running the detector, so the evaluation never grades the detector against its own output.

**Chain scenario.** Rules R2/R3 require one IP to scan then inject. In the raw recordings the scan is from `10.0.0.70` and the SQLi from `10.0.0.80`, so the chain can never fire. `src/dataset/make_chain_scenario.py` rewrites the SQLi source IP to the scanner's and shifts its timestamps to start 60 s after the scan; payloads and inter-request gaps are unchanged. The script keeps the construction reproducible and reviewable.

**Replay.** `src/replay.py` plays a log back to stdout with original timing or instantly (`--speed 0`), driving the whole pipeline offline. It is the demo fallback if a live attack fails.

**Feedback and threshold tuning.** Every Telegram verdict is appended to `data/feedback.jsonl` as `(event_id, rule_ids, verdict)`. `src/feedback/tune_thresholds.py` counts false-positive verdicts per rule and nudges the relevant threshold one bounded step, logging every change. This is explicit knowledge revision — not retraining a model (Lecture 7) — and is deliberately bounded so a noisy feedback stream cannot blind the detector. Confirmed attackers become knowledge-graph facts (Ivan's side) and via rule R4 raise the severity of that IP's next incident.

## 6. Evaluation results (Illya)

**Detection metrics** (per request, 968-request labelled dataset, `PYTHONPATH=src python -m evaluate`):

| Measure | Result | Target | |
|---|---|---|---|
| Recall | 98.4% (245/249) | ≥ 90% | PASS |
| False-positive rate | 0.0% (0/719) | ≤ 5% | PASS |
| Max alert latency | 5.0 s | < 30 s | PASS |

Recall by type: brute_force 100% (17/17), dir_scan 100% (66/66), sqli 97.6% (162/166). The four missed SQLi requests are blind time-based payloads with no query-string signal; nginx does not log request bodies (scope limit, §8).

**Scenario evaluation** (`PYTHONPATH=src python -m evaluate_scenarios`). Each scenario is replayed through the full pipeline with the LLM stubbed out. Every alert is checked for: expected incident and severity; non-empty rule trace; a knowledge-graph proof for every offered action; and the two Block-IP safety rules.

| Scenario | Incidents | Alerts | Properties checked |
|---|---|---|---|
| brute_force | high → critical | 2 | severity, trace, graph proof, Block IP only ≥ high |
| dir_scan | medium | 1 | Block IP correctly **not** offered |
| sqli | high | 1 | severity, trace, graph proof |
| scan_then_sqli | medium → **critical** | 2 | R2+R3 lift SQLi to critical via chain |
| benign | — | **0** | no false alerts |
| brute_force + allowlist | high, critical | 2 | Block IP **never** offered for allowlisted IP |

The key row is `scan_then_sqli`: SQLi alone is *high*, but because the same IP scanned first, R2 derives `chain` and R3 raises it to *critical* — the knowledge chain changing the outcome end to end.

> The chain severity and scenario run depend on Cillian's rule engine (§3). Until that merges, `evaluate_scenarios` tests skip and the critical row is pending; detection metrics and chain-scenario construction are independent and verified now.

## 7. Changes since the proposal, with reasons (everyone)
- **Knowledge graph, inheritance (K3):** the proposal example put `account_lockout` directly on `T1110.001`. We put mitigations on the parent technique and let sub-techniques inherit them, because that is how ATT&CK lists them and it avoids copying facts.
- **Knowledge graph, `ResponseSlot` and `actsOn`:** added so the graph tells the CSP which slot (network, account, application) each action belongs to.
- **Knowledge graph, `Attacker` and `confirmedAttackerOf`:** added to store confirmed attackers from the feedback store, as in the proposal's design diagram.
- **Knowledge graph, consistency check:** added so a mistake in the hand-written facts can't break the graph without anyone noticing.
- **CSP, constraint C4:** added. The proposal had three constraints, but a brute force where a login then succeeds needs an account action (Reset password), and nothing forced one.
- **CSP, severity as a variable:** the proposal treated severity as an input. Making it a variable with one value turns C2 into a real binary constraint, so forward checking can use it.
- **CSP, degree and LCV heuristics:** the proposal only named MRV. We added degree as MRV's tie-break and LCV for value order, both from Lecture 5.
- **CSP, every solution, not the first:** the proposal said the solver "finds the solution". We need all of them, because the buttons are every action that appears in some solution.
- **LLM model:** we started with `llama-3.3-70b-versatile` on Groq. It stopped being available to us, so we switched to `openai/gpt-oss-120b`. Only the model name changed.

## 8. Limitations and future work (everyone)
- **Knowledge graph, hand-built knowledge:** the facts were written by hand from ATT&CK and the OWASP cheat sheets and cover only 4 attack types. A new attack type needs new facts first (the knowledge acquisition bottleneck, Lecture 8). Future work: import ATT&CK's published data automatically.
- **Knowledge graph, simple ontology check:** it checks types, domain, range and labels, but it is not full OWL reasoning.
- **Knowledge graph, XSS mapping:** ATT&CK has no exact technique for reflected XSS, so we use the detector's mapping to `T1189` (Drive-by Compromise), which is the closest fit.
- **CSP, small problem:** each problem has at most four variables and a few values, so the heuristics only save a handful of steps. They matter more as actions and constraints grow. We kept the constraints few on purpose, as Bianca's feedback suggested.
- **Grounding check, patterns only:** it checks the actions, IDs, IPs and that the severity is stated, but it can't understand meaning. A reply like "this is not high" or an invented claim in plain words could still pass. Future work: a second check that compares sentences against the facts.
- **Actions, dry run only:** Block IP writes a deny rule to a file and is never applied to nginx, and the other actions only say what they would do. Future work: apply approved blocks for real, with an undo.
- **Telegram, one chat:** alerts go to one chat and any member can approve. Future work: roles, so only certain people can approve blocking.

## 9. Use of generative AI tools
See the README.
