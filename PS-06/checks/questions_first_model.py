"""Throwaway SIMULATION: how many missing facts must be filled in before the top-10 is certain?
Score = weighted sum of six factors in [0,1]. Unknown factors make the score an interval."""
import random, statistics as st
W = dict(quantum=.25, shelf=.20, exposure=.15, critical=.20, expiry=.05, agility=.15)
OWNER = ["shelf", "critical", "agility"]          # needs a person
LEVELS = [0, .25, .5, .75, 1]
def estate(n, miss, rng):
    A = []
    for _ in range(n):
        q = 1.0 if rng.random() < .55 else rng.choice([0, .25])   # broken by Shor, or not
        t = dict(quantum=q, exposure=rng.choice(LEVELS), expiry=rng.choice(LEVELS), **{k: rng.choice(LEVELS) for k in OWNER})
        known = {k: (k not in OWNER or rng.random() > miss) for k in W}
        A.append((t, known))
    return A
def bounds(a):
    t, kn = a
    lo = sum(W[k] * t[k] for k in W if kn[k]); return lo, lo + sum(W[k] for k in W if not kn[k])
def settled(A, k):
    b = [bounds(a) for a in A]; order = sorted(range(len(A)), key=lambda i: -b[i][0]); top = set(order[:k])
    return min(b[i][0] for i in top) >= max(b[i][1] for i in range(len(A)) if i not in top) - 1e-9
def run(A, k, policy, rng):
    A = [(t, dict(kn)) for t, kn in A]; asked = 0
    while not settled(A, k):
        b = [bounds(a) for a in A]
        unk = [(i, f) for i, (t, kn) in enumerate(A) for f in kn if not kn[f]]
        if policy == "random": i, f = rng.choice(unk)
        else:
            lows = sorted((x[0] for x in b), reverse=True); highs = sorted((x[1] for x in b), reverse=True)
            cut_lo, cut_hi = lows[k - 1], highs[k]          # the cut line lies in here
            cand = [(i, f) for i, f in unk if b[i][1] > cut_lo + 1e-12 and b[i][0] < cut_hi - 1e-12] or unk
            i, f = max(cand, key=lambda x: (W[x[1]], b[x[0]][1]))
        A[i][1][f] = True; asked += 1
    return asked
for n in (50, 200, 500):
    for miss in (.5, .9):
        tot, g, r = [], [], []
        for s in range(60 if n < 500 else 20):
            rng = random.Random(s); A = estate(n, miss, rng)
            tot.append(sum(not v for _, kn in A for v in kn.values()))
            g.append(run(A, 10, "guided", rng)); r.append(run(A, 10, "random", rng))
        print(f"assets={n:4} missing={miss:.0%}  unknown facts={st.mean(tot):6.0f}  guided={st.mean(g):6.0f} ({st.mean(g)/st.mean(tot):.0%})  random={st.mean(r):6.0f} ({st.mean(r)/st.mean(tot):.0%})")
