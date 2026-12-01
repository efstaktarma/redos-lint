import unittest, redos_lint as r, time, re
BAD = [r'(a+)+$', r'(a*)*b', r'(ab|a.)*c', r'(\w+\s?)*$', r'(.*a){3,}x', r'.*.*=.*', r'(x+x+)+y']
GOOD = [r'^\d{3}-\d{4}$', r'[a-z]+@[a-z]+\.com', r'(foo|bar)+', r'\s*,\s*', r'^(\d+)\.(\d+)$', r'a+b+c+']
class T(unittest.TestCase):
    def test_bad(self):
        for p in BAD: self.assertTrue(r.lint(p), p)
    def test_good(self):
        for p in GOOD: self.assertEqual(r.lint(p), [], p)
    def test_real_blowup(self):
        t=r.probe(r'(a+)+$', 22); self.assertGreater(t, 0.05)
if __name__ == '__main__': unittest.main()

class TestScan(unittest.TestCase):
    def test_scan_source(self):
        import redos_lint as r
        src = 'import re\nre.compile(r"(a+)+$")\nre.match(r"^[a-z]+$", x)\n'
        hits = r.scan_source(src)
        self.assertEqual(len(hits), 1); self.assertEqual(hits[0][0], 2)


class TestUnrolled(unittest.TestCase):
    def test_unrolled_loop_not_flagged(self):
        self.assertEqual(r.lint(r"'([^'\\]*(?:\\.[^'\\]*)*)'"), [])
    def test_still_flags_classic(self):
        self.assertTrue(r.lint(r'(a+)+b'))

