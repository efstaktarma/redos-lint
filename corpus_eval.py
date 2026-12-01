"""Recall/FP eval on known-ReDoS corpus (OWASP/CVE-style, written from public examples) vs safe patterns.
Each bad: (pattern, attack-string builder). Ground truth by timing."""
import re, time, signal, sys, redos_lint as r
BAD = [
 (r'^(a+)+$', 'a'*24+'!'), (r'^(a*)*$', 'a'*24+'!'), (r'^(a|aa)+$', 'a'*30+'!'),
 (r'^(a|a?)+$', 'a'*24+'!'), (r'^([a-zA-Z]+)*$', 'a'*24+'!'),
 (r'^(([a-z])+.)+[A-Z]([a-z])+$', 'a'*26+'!'),            # OWASP evil regex
 (r'^(\d+)*$', '1'*26+'x'), (r'(.*a){12}', 'a'*24+'b'),
 (r'^(\w+\s?)*$', 'word '*8+'!'*1 if False else 'a'*26+'!'),
 (r'^[\w.]+(\.[\w.]+)*@x$', 'a'*28+'!'),                    # email-style
 (r'^(\s*\w+\s*)+$', 'a'*26+'!'),
 (r'(x+x+)+y', 'x'*26), (r'^(.*?,){11}P', ',a'*14),
 (r'<(\w+)(\s+\w+="[^"]*")*\s*>', None),                    # safe-ish control placeholder
]
GOOD = [r'^\d{3}-\d{4}$', r'[a-z]+@[a-z]+\.com', r'(foo|bar)+', r'\s*,\s*', r'^(\d+)\.(\d+)$', r'a+b+c+',
 r'^[A-Za-z0-9_]+$', r'^(?:\d{1,3}\.){3}\d{1,3}$', r'\bfoo\b', r'^https?://[^\s/]+(/\S*)?$',
 r'^(\w+)=(\w+)$', r'^\s*#.*$', r'(?:ab)+c', r'^[^@\s]+@[^@\s]+\.[^@\s]+$', r'\d+(\.\d+)?', r'^(?:[a-z]+-)*[a-z]+$']
def slow(p, s, lim=0.3):
    class TO(Exception): pass
    t=time.perf_counter(); rx=re.compile(p)
    # no signal on Windows: measure with small size only (inputs chosen to finish < few s)
    rx.search(s); return time.perf_counter()-t
tp=fn=0; rows=[]
for p,s in BAD:
    if s is None: continue
    t=slow(p,s); f=r.lint(p); real=t>0.05
    rows.append((p,round(t,3),real,f))
    if real: tp+= bool(f); fn += (not f)
fp=sum(1 for p in GOOD if r.lint(p))
for x in rows: print(x)
print('confirmed-slow flagged %d / %d ; good flagged (FP) %d / %d'%(tp,tp+fn,fp,len(GOOD)))
print('FP:',[p for p in GOOD if r.lint(p)])
