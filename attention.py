"""Decides where the next generation should look, from the measurements in results.json.

  E   cost of a workload      ticks per byte of the current best candidate
  B   budget                  ticks per byte of the fastest other entry, libraries included
  residual  = max(0, E/B - 1)            opens only when the cost outruns the budget
  coherence = share of the gap that is larger than the measurement noise, 0..1
  base      = residual * coherence
  trace     = the part of the old pressure that is still unresolved, halved
  hold      = advantage of the previous focus, halved each time it is kept
  focus     = the largest base + trace + hold, one winner

Nothing opens (focus None) when every residual is within the noise: time to stop. In the runs so
far, trace and hold never chose differently from "the largest gap" (plain_choice).
"""
NOISE = 0.03
KEEP_TRACE, HOLD = 0.5, 0.25

def controller(times, best, scored, before=None):
    before = before or {}
    trace, last, held = before.get("trace", {}), before.get("focus"), before.get("held", 0)
    rows = []
    for w in scored:
        E = times[best][w]
        top = min((k for k in times if k != best), key=lambda k: times[k][w][0])
        B = times[top][w]
        residual = max(0.0, E[0] / B[0] - 1)
        noise = ((E[2] - E[1]) + (B[2] - B[1])) / 2
        coherence = min(1.0, max(0.0, E[0] - B[0]) / noise) if noise else 1.0
        base = residual * coherence if residual > NOISE else 0.0
        old = min(trace.get(w, 0.0), base)          # what was closed since then no longer presses
        hold = HOLD * 0.5 ** held * base if w == last else 0.0
        rows.append(dict(workload=w, best=E[0], fastest_other=top, other=B[0], gap=round(E[0] / B[0], 3),
                         residual=round(residual, 3), coherence=round(coherence, 2),
                         salience=round(base + KEEP_TRACE * old + hold, 4)))
    rows.sort(key=lambda r: (-r["salience"], -r["gap"]))
    focus = rows[0]["workload"] if rows[0]["salience"] > 0 else None
    return dict(focus=focus, held=held + 1 if focus == last else 0, gaps=rows,
                trace={r["workload"]: r["salience"] for r in rows},
                plain_choice=max(rows, key=lambda r: r["gap"])["workload"])   # for comparison: largest gap only

def pareto_front(times, pool, scored):
    beats = lambda a, b: all(times[a][w][0] <= times[b][w][0] * 1.01 for w in scored) \
        and any(times[a][w][0] < times[b][w][0] * (1 - NOISE) for w in scored)
    return [k for k in pool if not any(beats(o, k) for o in pool if o != k)]
