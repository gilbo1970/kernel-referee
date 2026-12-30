"""What the person prefers, and what a run may cost. Correctness is not negotiable here: only
proven candidates ever reach these functions.

goals/GOAL/policy.json overrides DEFAULTS. "answers" is written by "referee.py decide" and keeps the
person's past choices, so that the same question is not asked twice.
"""
import copy, json, statistics, time

DEFAULTS = {
    "min_gain_pct": 3,           # a smaller improvement of the total score is a tie
    "max_loss_pct": 5,           # a workload may lose this much without asking
    "protected": {},             # tighter or looser limits for single workloads, {"mixed": 2}
    "weights": {},               # weight in the total score, default 1
    "patience": 2,               # stop after this many generations without such an improvement
    "budget": {
        "minutes": 120,              # whole run, wall clock
        "proof_minutes": 60,         # all proofs together, wall clock
        "minutes_per_proof": 15,     # one candidate
        "planner_calls": 10,
        "money_usd": 0,              # 0: only a planner that is declared free may run
        "minutes_per_percent": 30},  # stop when a 1% improvement costs more than this
    "answers": []}
def slack(x):
    """How far a later measurement may be from the answered one and still be the same trade: another
    machine easily moves a large difference by a quarter, a small one by 2 percentage points."""
    return max(2.0, abs(x) / 4)

def load(path, profile=None):
    """An answer belongs to the build profile it was given for. With another one the question is open again."""
    p = copy.deepcopy(DEFAULTS)
    if path.exists():
        given = json.loads(path.read_text())
        unknown = (given.keys() - DEFAULTS.keys()) | (given.get("budget", {}).keys() - DEFAULTS["budget"].keys())
        if unknown: raise SystemExit(f"{path}: unknown setting {', '.join(sorted(unknown))}")
        p["budget"].update(given.pop("budget", {})); p.update(given)
        p["answers"] = [a for a in p["answers"] if None in (profile, a.get("profile")) or a["profile"] == profile]
    return p

# ---- budget

class Budget:
    def __init__(self, limits, clock=time.time):
        self.max, self.clock, self.t0 = limits, clock, clock()
        self.proof = self.calls = self.money = 0
    def minutes(self): return (self.clock() - self.t0) / 60
    def exhausted(self):
        for what, used, limit in (("minutes", self.minutes(), self.max["minutes"]),
                                  ("proof minutes", self.proof / 60, self.max["proof_minutes"])):
            if used >= limit: return f"{limit} {what} used"
    def proof_seconds(self):
        """How long the next proof may take."""
        return 60 * max(0, min(self.max["minutes_per_proof"], self.max["proof_minutes"] - self.proof / 60,
                               self.max["minutes"] - self.minutes()))
    def planner(self, price):
        """Why the planner may not be called now, or None. price: dollars per call, None if unknown."""
        if self.calls >= self.max["planner_calls"]: return f"{self.calls} planner calls used"
        if price is None: return "the planner's price is unknown, declare it with --planner-cost (0 if it is free)"
        if self.money + price > self.max["money_usd"]: return f"another planner call would exceed {self.max['money_usd']} USD"
    def spent(self):
        return dict(minutes=round(self.minutes(), 1), proof_minutes=round(self.proof / 60, 1),
                    planner_calls=self.calls, money_usd=round(self.money, 2))

def not_worth_it(history, policy):
    """Why another generation is not worth its price, or None. The estimate is simple: the next
    one will cost and bring what the last one did."""
    past = [h for h in history if h.get("gain_pct") is not None]
    n = policy["patience"]
    if len(past) >= n and all(h["gain_pct"] < policy["min_gain_pct"] for h in past[-n:]):
        return f"{n} generations in a row improved less than {policy['min_gain_pct']}%"
    if past and past[-1]["gain_pct"] > 0:
        price = past[-1]["minutes"] / past[-1]["gain_pct"]
        if price > policy["budget"]["minutes_per_percent"]: return f"the last generation cost {price:.0f} minutes per 1%"

# ---- choice

def trade(runs, old, new, policy, score):
    """What moving from old to new brings, from several measurements. A loss counts only if it
    is over the limit in the median and shows in every single run."""
    ratio = {w: [r[new][w][0] / r[old][w][0] for r in runs] for w in runs[0][old] if w[0] != "("}
    pct = {w: round(100 * (statistics.median(x) - 1), 1) for w, x in ratio.items()}
    limit = lambda w: policy["protected"].get(w, policy["max_loss_pct"])
    return dict(name=new, gain_pct=round(100 * (1 - statistics.median(score(r[new]) / score(r[old]) for r in runs)), 1),
                losses={w: p for w, p in pct.items() if p > limit(w) and min(ratio[w]) > 1}, change_pct=pct)

def answered(t, policy):
    """True: the person already accepted a trade at least as bad. False: already refused one at
    least as good. None: a new question."""
    for a in reversed(policy["answers"]):
        if a["accepted"]:
            if t["gain_pct"] >= a["gain_pct"] - slack(a["gain_pct"]) and all(w in a["losses"] and p <= a["losses"][w] + slack(a["losses"][w]) for w, p in t["losses"].items()): return True
        elif t["gain_pct"] <= a["gain_pct"] + slack(a["gain_pct"]) and all(t["losses"].get(w, -99) >= p - slack(p) for w, p in a["losses"].items()): return False

def choose(runs, pool, best, policy, score):
    """(the candidate to use, open trades). A clear winner replaces the current one. A candidate
    that wins in total but loses too much somewhere is the person's decision."""
    if best is None:
        best = min(pool, key=lambda k: statistics.median(score(r[k]) for r in runs), default=None)
    while best:
        trades = [t for k in pool if k != best for t in [trade(runs, best, k, policy, score)]
                  if t["gain_pct"] >= policy["min_gain_pct"]]
        clear = [t for t in trades if not t["losses"] or answered(t, policy)]
        if not clear: break
        best = max(clear, key=lambda t: t["gain_pct"])["name"]
    if not best: return None, []
    open_, seen = [], []
    for t in sorted((t for t in trades if answered(t, policy) is None), key=lambda t: -t["gain_pct"]):
        twin = any(all(abs(t["change_pct"][w] - s["change_pct"][w]) <= 3 for w in t["change_pct"]) for s in seen)
        if not twin: open_.append(t); seen.append(t)
    return best, open_[:3]

def record(path, decision, choice, why, profile=None):
    """Store the person's answer to the open question."""
    given = json.loads(path.read_text()) if path.exists() else {}
    names = [t["name"] for t in decision["alternatives"]]
    if choice not in names + [decision["current"]]:
        raise SystemExit(f"choose one of: {decision['current']}, {', '.join(names)}")
    for t in decision["alternatives"]:
        if choice in (t["name"], decision["current"]):
            given.setdefault("answers", []).append(dict(
                date=time.strftime("%Y-%m-%d"), current=decision["current"], candidate=t["name"],
                accepted=choice == t["name"], gain_pct=t["gain_pct"], losses=t["losses"], why=why, **({"profile": profile} if profile else {})))
    path.write_text(json.dumps(given, indent=1, ensure_ascii=False) + "\n")
