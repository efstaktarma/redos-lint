# redos_lint (AI-made, MIT, prototype)
Static heuristic ReDoS check for Python `re` patterns. Stdlib only. `python redos_lint.py "(a+)+$"` -> exit 1 if flagged.
Scan code: `python redos_lint.py --scan <file-or-dir>` (finds `re.compile/match/...` string literals via ast; exit 1 if any flagged). pre-commit hook: `.pre-commit-hooks.yaml`.
Tests: `python -m unittest test_redos_lint` (3/3).
Measured 2026-12-01: 962 regex literals from CPython stdlib -> 23 flagged; 0 confirmed slow with 5 generic attack strings (precision UNPROVEN, likely many false positives; recall not measured). No users yet.

2026-12-01 corpus_eval.py (13 known-evil patterns timed + 16 safe): recall 8/9 confirmed-slow flagged (miss: `^(a|aa)+$` — sre merges branches), FP 0/16 after fixing `(?:[a-z]+-)*[a-z]+` (adjacent check limited to single-char repeats; separator-aware nested check). Corpus is small/self-written.

2026-12-01 (v0.2) delimited-loop rule + \d\w\s categories: `^\d+(\.\d+)*$`-style version regexes no longer flagged. --scan on CPython 3.12 Lib (non-test): 29 -> 5 flagged (remaining likely FPs, e.g. unrolled-loop idiom); corpus recall 8/9, FP 0/16 unchanged.

2026-12-01 (v0.3) --confirm: after the static flag, runs timed attack strings (3000 repeats of candidate chars with prefix/suffix) in a child process with timeout; only confirmed-slow patterns are reported. `python redos_lint.py --confirm PATTERN` or `--scan DIR --confirm` (exit 1 only if confirmed). Real-world check: Pygments 2.21.0 lexer rules (8924 unique regexes) -> 395 static flags -> 27 confirmed slow; e.g. ScalaLexer string rule `\"(\\\\\\\\|\\\\\"|[^\"])*\"` takes 29 s on a 40-char unterminated string (already reported upstream: pygments#3247/#3249). 10 tests.
