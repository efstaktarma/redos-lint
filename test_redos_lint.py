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

class TestUnrolled(unittest.TestCase):
    def test_unrolled_loop_not_flagged(self):
        self.assertEqual(r.lint("'([^'BB]*(?:BB.[^'BB]*)*)'".replace("BB", chr(92)*2)), [])
    def test_still_flags_classic(self):
        self.assertTrue(r.lint(r'(a+)+b'))

class TestDisjointAlt(unittest.TestCase):
    def test_escape_or_nonquote_safe(self):
        self.assertEqual(r.lint('"(BB.|[^"BB])*"'.replace("BB", chr(92)*2)), [])
    def test_overlapping_still_flagged(self):
        self.assertTrue(r.lint('(BB.|[^"])*x'.replace("BB", chr(92)*2)))
        self.assertTrue(r.lint('(BBw+|BBd+)*x'.replace('BB', chr(92))))

class TestConfirm(unittest.TestCase):
    def test_confirm_evil(self):
        self.assertTrue(r.confirm('(a+)+b'))
    def test_confirm_safe(self):
        self.assertIsNone(r.confirm('^[a-z]+$'))
    def test_confirm_scala_string(self):
        p = '"(BB|BB"|[^"])*"'.replace('BB', chr(92) * 2)
        self.assertTrue(r.confirm(p))

if __name__ == "__main__":
    unittest.main()


class TestScanRegression(unittest.TestCase):
    def test_scan_source_does_not_crash(self):
        import redos_lint as r
        src = "import re\nre.compile('(a+)+$')\nre.match('abc', 'abc')\n"
        out = r.scan_source(src, 'x.py')
        self.assertEqual(len(out), 1)
