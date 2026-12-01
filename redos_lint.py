"""redos_lint: static heuristic check for ReDoS-prone regex (Python re). AI-made, MIT.
Flags: nested quantifiers ((a+)+), quantified group with alternation of overlapping branches ((a|a)*),
adjacent unbounded quantifiers on overlapping classes (.*.*). Optional --probe: timed attack test."""
import re, sys, time, json, warnings
warnings.simplefilter("ignore")
try:
    import re._parser as sp
except ImportError:
    import sre_parse as sp
MAXR = sp.MAXREPEAT
REP = (sp.MAX_REPEAT, sp.MIN_REPEAT)

def _unbounded(op, av):
    return av[1] >= MAXR

_CAT = {'CATEGORY_DIGIT': set(map(ord, '0123456789')),
        'CATEGORY_SPACE': set(map(ord, ' \t\n\r\f\v')),
        'CATEGORY_WORD': set(map(ord, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_'))}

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
                elif str(o) == 'CATEGORY' and str(a) in _CAT: s.update(_CAT[str(a)])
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

def _neg_excludes(body, lead):
    """body is a single negated class [^...] that never matches any char in lead (unrolled-loop idiom)"""
    if len(body) != 1 or str(body[0][0]) != 'IN': return False
    items = body[0][1]
    if not items or str(items[0][0]) != 'NEGATE': return False
    ex = set()
    for o, a in items[1:]:
        if str(o) == 'LITERAL': ex.add(a)
        elif str(o) == 'RANGE': ex.update(range(a[0], a[1] + 1))
        else: return False
    return lead <= ex
def _delimited(body):
    r"""outer loop body starts with a mandatory literal/class that no inner unbounded repeat can match
    ((?:\.\d+)* , (?:-[a-z]+)* ) -> iterations are delimited, no ambiguous split"""
    body = list(body)
    while len(body) == 1 and str(body[0][0]) == 'SUBPATTERN': body = list(body[0][1][-1])
    if len(body) < 2 or str(body[0][0]) not in ('LITERAL', 'IN'): return False
    lead = _first_set([body[0]])
    if not lead or 'ANY' in lead: return False
    for o, a in body[1:]:
        if str(o) in ('MAX_REPEAT', 'MIN_REPEAT') and _unbounded(o, a):
            fs = _first_set(a[2])
            if _neg_excludes(a[2], lead): continue
            if fs is None or 'ANY' in fs or (fs & lead): return False
        elif str(o) not in ('LITERAL', 'IN', 'ANY', 'NOT_LITERAL', 'MAX_REPEAT', 'MIN_REPEAT'):
            return False
    return True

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
                                if not _branches_disjoint(a2[1]):
                                    findings.append('overlapping-alternation-in-loop')
            cur = _first_set(body) if unb and len(body) == 1 and str(body[0][0]) in ('LITERAL', 'IN', 'ANY') else None
            if cur is not None and prev_unb is not None and ('ANY' in cur or 'ANY' in prev_unb or (cur & prev_unb)):
                findings.append('adjacent-unbounded-overlap')
            prev_unb = cur
            _walk(body, findings, in_unb or (unb and not _delimited(body)))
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

def _branches_disjoint(branches):
    sets = [_first_set(b) for b in branches]
    if len(branches) == 2:
        for i in (0, 1):
            if sets[i] is None and sets[1-i] and 'ANY' not in sets[1-i] and _neg_excludes(branches[i], sets[1-i]):
                return True
    return not (any(x is None for x in sets) or _overlap(sets))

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

_CONFIRM_CHILD = r"""
import re, sys, time, json
p = json.loads(sys.stdin.read())
rx = re.compile(p)
lits = [c for c in dict.fromkeys(p) if not c.isalnum() and c not in '\\()[]{}*+?|^$.']
chars = list(dict.fromkeys(['a', ' ', '0', '\\', '"', "'", '\n', '-', '.', '_', '/', '=', ',', ':', 'x'] + lits))
prefs = ['', '"', "'", '/', '<', '(', '[', 'a', ' ']
sufs = ['', '!', '\n', '"', "'"]
for c in chars:
    for pf in prefs:
        for sf in sufs:
            s = pf + c * 3000 + sf
            print(json.dumps([c, pf, sf]), flush=True)
            t = time.perf_counter(); rx.search(s); d = time.perf_counter() - t
            if d > 0.4:
                print('SLOW ' + json.dumps([c, pf, sf, d]), flush=True); sys.exit(0)
print('OK')
"""

def confirm(pattern, timeout=6):
    """run timed attack strings in a child process. returns None (not slow) or (char, prefix, suffix, seconds|None=timeout)"""
    import subprocess, json as _j
    try:
        r = subprocess.run([sys.executable, '-c', _CONFIRM_CHILD], input=_j.dumps(pattern), capture_output=True, text=True, timeout=timeout, encoding='utf8')
    except subprocess.TimeoutExpired as e:
        o = e.stdout.decode('utf8', 'replace') if isinstance(e.stdout, bytes) else (e.stdout or '')
        ls = o.strip().splitlines()
        return tuple(_j.loads(ls[-1])) + (None,) if ls else ('?', '', '', None)
    ls = r.stdout.strip().splitlines()
    if ls and ls[-1].startswith('SLOW'): return tuple(_j.loads(ls[-1][5:]))
    return None

__RE_FUNCS = {'compile', 'search', 'match', 'fullmatch', 'findall', 'finditer', 'sub', 'subn', 'split'}

def scan_source(src, filename='<src>'):
    """find re.<func>("literal", ...) calls in Python source; return [(line, pattern, findings)]"""
    import ast
    out = []
    try:
        tree = ast.parse(src, filename)
    except SyntaxError:
        return out
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _RE_FUNCS            and isinstance(node.func.value, ast.Name) and node.func.value.id == 're' and node.args            and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            pat = node.args[0].value
            f = [x for x in lint(pat) if not x.startswith('invalid')]
            if f: out.append((node.lineno, pat, f))
    return sorted(out)

def scan_paths(paths):
    import os
    hits = []
    for p in paths:
        files = []
        if os.path.isdir(p):
            for r, ds, fs in os.walk(p):
                ds[:] = [d for d in ds if d not in ('.git', '__pycache__', 'venv', '.venv', 'node_modules')]
                files += [os.path.join(r, x) for x in fs if x.endswith('.py')]
        else:
            files.append(p)
        for fp in files:
            try: src = open(fp, encoding='utf8', errors='replace').read()
            except OSError: continue
            for ln, pat, f in scan_source(src, fp):
                hits.append((fp, ln, pat, f))
    return hits

if __name__ == '__main__':
    args = sys.argv[1:]
    conf = '--confirm' in args
    args = [a for a in args if a != '--confirm']
    if args and args[0] == '--scan':
        hits = scan_paths(args[1:] or ['.'])
        if conf: hits = [h for h in hits if confirm(h[2])]
        for fp, ln, pat, f in hits:
            print('%s:%d: possible ReDoS %s: %r' % (fp, ln, ','.join(f), pat))
        sys.exit(1 if hits else 0)
    if conf:
        out = {}
        for p in args:
            f = [x for x in lint(p) if not x.startswith('invalid')]
            c = confirm(p) if f else None
            out[p] = {'flags': f, 'confirmed_slow': bool(c), 'attack': c}
        print(json.dumps(out, ensure_ascii=False, indent=1))
        sys.exit(1 if any(v['confirmed_slow'] for v in out.values()) else 0)
    out = {p: lint(p) for p in args}
    print(json.dumps(out, ensure_ascii=False, indent=1))
    sys.exit(1 if any(v for v in out.values()) else 0)
