"""Exhaustive finite abstract model, not a proof of Rust or SQL implementation."""
from collections import deque
COSTS=((1,2),(2,1),(1,1)); CAP=(3,3)

def totals(states):
    return tuple(sum(c[i] for c,s in zip(COSTS,states) if s in {'reserved','running','uncertain','committed','charged_uncertain'}) for i in range(2))

def successors(s):
    for i,state in enumerate(s):
        if state=='new':
            options=['reserved'] if all(x+y<=z for x,y,z in zip(totals(s),COSTS[i],CAP)) else []
        else: options={'reserved':['running','cancelled'],'running':['uncertain','committed'],'uncertain':['charged_uncertain']}.get(state,[])
        for v in options: yield s[:i]+(v,)+s[i+1:]

def check():
    init=('new',)*len(COSTS); todo=deque([init]); seen={init}; edges=0
    while todo:
        s=todo.popleft(); assert all(x<=y for x,y in zip(totals(s),CAP))
        for t in successors(s):
            edges+=1
            if t not in seen: seen.add(t); todo.append(t)
    return len(seen),edges
if __name__=='__main__': print('Abstract reachable states, transitions:',*check())
