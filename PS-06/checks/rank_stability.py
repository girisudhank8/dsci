"""Throwaway SIMULATION: does an exact rank survive small changes to the weights? Compare exact top-10 with a three-tier split."""
import random,statistics as st
W=[.25,.20,.15,.20,.05,.15]; L=[0,.25,.5,.75,1]
def go(n,sw,rng):
    A=[[1 if rng.random()<.55 else rng.choice([0,.25])]+[rng.choice(L) for _ in range(5)] for _ in range(n)]
    sc=lambda w:[sum(a*b for a,b in zip(x,w)) for x in A]
    def tier(s):
        o=sorted(range(n),key=lambda i:-s[i]); t=[0]*n
        for r,i in enumerate(o): t[i]=0 if r<n*.2 else 1 if r<n*.6 else 2
        return o,t
    o0,t0=tier(sc(W)); top0=set(o0[:10]); keep=[];same=[];two=[];first=[]
    for _ in range(40):
        w=[x*rng.uniform(1-sw,1+sw) for x in W]; s=sum(w); o,t=tier(sc([x/s for x in w]))
        keep.append(len(top0&set(o[:10]))/10); same.append(sum(a==b for a,b in zip(t,t0))/n); two.append(sum(abs(a-b)==2 for a,b in zip(t,t0))); first.append(o[:10]==o0[:10])
    return st.mean(keep),st.mean(same),max(two),st.mean(first)
for sw in(.2,.4):
    r=[go(300,sw,random.Random(i)) for i in range(40)]
    print(f"weights +/-{sw:.0%}: top-10 members kept={st.mean(x[0] for x in r):.0%}  exact top-10 order unchanged={st.mean(x[3] for x in r):.0%}  same tier={st.mean(x[1] for x in r):.0%}  jumped two tiers={max(x[2] for x in r)}")
