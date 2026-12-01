"""redos_lint: static heuristic check for ReDoS-prone regex (Python re). AI-made, MIT.
Flags: nested quantifiers ((a+)+), quantified group with alternation of overlapping branches ((a|a)*),
adjacent unbounded quantifiers on overlapping classes (.*.*). Optional --probe: timed attack test."""
import re, sys, time, json
try:
    import re._parser as sp
except ImportError:
    import sre_parse as sp
MAXR = sp.MAXREPEAT
REP = (sp.MAX_REPEAT, sp.MIN_REPEAT)

def _unbounded(op, av):
    return av[1] >= MAXR

def _first_set(items):
    """rough set of chars/categories a sub-pattern can start with; None=anything"""
    s = set()
    for op, av in items:
        name = str(op)
        if name == 'LITERAL': s.add(av); return s
        if name == 'ANY': return {'ANY'}
        if name == 'IN':
            for o, a in av:
                if str(o) == 'LITERAL': s.add(a)
                elif str(o) == 'RANGE': s.update(range(a[0], min(a[1], a[0]+300)+1))
                else: return None
            return s
        if name == 'SUBPATTERN': 
            r = _first_set(av[-1]); 
            if r is None: return None
            return s | r
        if name == 'BRANCH':
            for b in av[1]:
                r = _first_set(b)
                if r is None: return None
                s |= r
            return s
        if str(op) in ('MAX_REPEAT', 'MIN_REPEAT'):
            r = _first_set(av[2]); 
            if r is None: return None
            s |= r
            if av[0] > 0: return s
            continue
        return None
    return s

def _separated(items, idx):
    """inner repeat followed by a mandatory literal/class disjoint from it ((?:[a-z]+-)* ) -> unambiguous split"""
    if idx + 1 >= len(items): return False
    a = _first_set(items[idx][1][2]); b = _first_set([items[idx+1]])
    if not a or not b or 'ANY' in a or 'ANY' in b: return False
    return not (a & b) and str(items[idx+1][0]) in ('LITERAL', 'IN')

def _walk(items, findings, in_unb=False):
    prev_unb = None
    items = list(items)
    for idx, (op, av) in enumerate(items):
        n = str(op)
        if n in ('MAX_REPEAT', 'MIN_REPEAT'):
            unb = _unbounded(op, av)
            body = av[2]
            if unb and in_unb and not _separated(items, idx):
                findings.append('nested-quantifier')
            if unb and any(str(o) == 'BRANCH' for o, _ in body) is False:
                pass
            if unb:
                for o, a in body:
                    if str(o) == 'SUBPATTERN':
                        for o2, a2 in a[-1]:
                            if str(o2) == 'BRANCH':
                                sets = [_first_set(b) for b in a2[1]]
                                if any(s is None for s in sets) or _overlap(sets):
                                    findings.append('overlapping-alternation-in-loop')
            cur = _first_set(body) if unb and len(body) == 1 and str(body[0][0]) in ('LITERAL', 'IN', 'ANY') else None
            if cur is not None and prev_unb is not None and ('ANY' in cur or 'ANY' in prev_unb or (cur & prev_unb)):
                findings.append('adjacent-unbounded-overlap')
            prev_unb = cur
            _walk(body, findings, in_unb or unb)
        else:
            prev_unb = None
            if n == 'SUBPATTERN': _walk(av[-1], findings, in_unb)
            elif n == 'BRANCH':
                for b in av[1]: _walk(b, findings, in_unb)

def _has_unb(items):
    for op, av in items:
        n = str(op)
        if n in ('MAX_REPEAT', 'MIN_REPEAT') and (_unbounded(op, av) or _has_unb(av[2])): return True
        if n == 'SUBPATTERN' and _has_unb(av[-1]): return True
        if n == 'BRANCH' and any(_has_unb(b) for b in av[1]): return True
    return False

def _overlap(sets):
    for i in range(len(sets)):
        for j in range(i+1, len(sets)):
            if (sets[i] & sets[j]) or 'ANY' in sets[i] or 'ANY' in sets[j]: return True
    return False

def lint(pattern, flags_verbose=False):
    try:
        tree = sp.parse(pattern, re.VERBOSE if flags_verbose else 0)
    except Exception as e:
        return ['invalid: %s' % e]
    f = []
    _walk(list(tree), f)
    return sorted(set(f))

def probe(pattern, n=26, limit=0.5):
    """timed attack: 'a'*n + '!' ; returns seconds (aborts only by size; use small n)"""
    rx = re.compile(pattern); t = time.perf_counter(); rx.search('a'*n + '!')
    return time.perf_counter() - t

if __name__ == '__main__':
    out = {p: lint(p) for p in sys.argv[1:]}
    print(json.dumps(out, ensure_ascii=False, indent=1))
    sys.exit(1 if any(v for v in out.values()) else 0)
