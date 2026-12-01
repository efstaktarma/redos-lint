# redos_lint (AI-made, MIT, prototype)
Static heuristic ReDoS check for Python `re` patterns. Stdlib only. `python redos_lint.py "(a+)+$"` -> exit 1 if flagged.
Tests: `python -m unittest test_redos_lint` (3/3).
Measured 2026-12-01: 962 regex literals from CPython stdlib -> 23 flagged; 0 confirmed slow with 5 generic attack strings (precision UNPROVEN, likely many false positives; recall not measured). No users yet.

2026-12-01 corpus_eval.py (13 known-evil patterns timed + 16 safe): recall 8/9 confirmed-slow flagged (miss: `^(a|aa)+$` — sre merges branches), FP 0/16 after fixing `(?:[a-z]+-)*[a-z]+` (adjacent check limited to single-char repeats; separator-aware nested check). Corpus is small/self-written.
