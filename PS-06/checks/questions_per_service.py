"""Throwaway SIMULATION. Owner facts belong to services, not assets. Baselines: ask all; ask only services holding quantum-vulnerable assets."""
import random,statistics as st
W=dict(quantum=.25,shelf=.20,exposure=.15,critical=.20,expiry=.05,agility=.15); OW=("shelf","critical"); L=[0,.25,.5,.75,1]
def sim(n,m,k,rng):
    S=[{f:rng.choice(L) for f in OW} for _ in range(m)]
    A=[(rng.randrange(m),W["quantum"]*(1 if rng.random()<.55 else rng.choice([0,.25]))+sum(W[f]*rng.choice(L) for f in("exposure","expiry","agility"))) for _ in range(n)]
    qs=sum(2 for s in range(m) if any(a==s for a,_ in A)); kn=[set() for _ in S]; asked=0
    truth=sorted((b+sum(W[f]*S[s][f] for f in OW) for s,b in A),reverse=True)
    while True:
        bd=[]
        for s,b in A:
            lo=b+sum(W[f]*S[s][f] for f in kn[s]); bd.append((lo,lo+sum(W[f] for f in OW if f not in kn[s])))
        lows=sorted((x[0] for x in bd),reverse=True); top=sorted(range(n),key=lambda i:-bd[i][0])[:k]; T=set(top)
        rest=max(bd[i][1] for i in range(n) if i not in T)
        if min(bd[i][0] for i in T)>=rest-1e-9: return asked,qs
        cut=lows[k-1]; gain={}
        for i,(s,_) in enumerate(A):
            if bd[i][1]>cut+1e-12:
                for f in OW:
                    if f not in kn[s]: gain[s,f]=max(gain.get((s,f),0),W[f]*(bd[i][1]-cut))
        s,f=max(gain,key=gain.get); kn[s].add(f); asked+=1
for n,m in((100,15),(300,40),(1000,120)):
    r=[sim(n,m,10,random.Random(i)) for i in range(40)]
    a,q=[x[0] for x in r],[x[1] for x in r]
    print(f"assets={n:5} services={m:4} all questions={st.mean(q):5.0f} guided={st.mean(a):5.1f} ({st.mean(a)/st.mean(q):.0%}, worst {max(x/y for x,y in r):.0%})")
