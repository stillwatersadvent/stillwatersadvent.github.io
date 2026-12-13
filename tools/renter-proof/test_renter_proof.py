import io, os, sys, tempfile, unittest
from contextlib import redirect_stdout, redirect_stderr
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import renter_proof as rp

def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = rp.main(list(argv))
    return code, out.getvalue() + err.getvalue()

class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        run("init", self.d)
        with open(os.path.join(self.d, "kitchen", "a photo #1.txt"), "wb") as f:
            f.write(b"hello")
    def test_init_keeps_existing_checklist(self):
        p = os.path.join(self.d, "CHECKLIST.txt")
        open(p, "w").write("mine\n"); run("init", self.d)
        self.assertEqual(open(p).read(), "mine\n")
    def test_dry_run_writes_nothing(self):
        code, out = run("seal", self.d, "--dry-run")
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(os.path.join(self.d, rp.MANIFEST)))
    def test_seal_verify_and_originals_untouched(self):
        p = os.path.join(self.d, "kitchen", "a photo #1.txt")
        before = (open(p, "rb").read(), os.stat(p).st_mtime_ns)
        self.assertEqual(run("seal", self.d)[0], 0)
        code, out = run("verify", self.d)
        self.assertEqual(code, 0, out)
        self.assertEqual(before, (open(p, "rb").read(), os.stat(p).st_mtime_ns))
        self.assertIn("NOT tamper-proof", out)
    def test_changed_missing_extra_all_confessed(self):
        run("seal", self.d)
        open(os.path.join(self.d, "kitchen", "a photo #1.txt"), "wb").write(b"x")
        os.remove(os.path.join(self.d, "CHECKLIST.txt"))
        open(os.path.join(self.d, "new.txt"), "w").write("n")
        code, out = run("verify", self.d)
        self.assertEqual(code, 1)
        for word in ("changed:", "missing:", "extra:"):
            self.assertIn(word, out)
    def test_truncated_manifest_refused(self):
        run("seal", self.d)
        p = os.path.join(self.d, rp.MANIFEST)
        lines = open(p).read().splitlines()
        open(p, "w").write("\n".join(lines[:-1]) + "\n")  # drop commit
        code, out = run("verify", self.d)
        self.assertEqual(code, 2); self.assertIn("commit", out)
    def test_report_not_extra_and_html_escaped(self):
        open(os.path.join(self.d, "kitchen", "<b>.txt"), "w").write("y")
        run("seal", self.d); run("report", self.d); run("report", self.d, "--html")
        self.assertEqual(run("verify", self.d)[0], 0)
        self.assertIn("&lt;b&gt;", open(os.path.join(self.d, "REPORT.html")).read())
    def test_empty_dir_and_symlink_skipped(self):
        d = tempfile.mkdtemp()
        self.assertEqual(run("seal", d)[0], 0)
        self.assertEqual(run("verify", d)[0], 0)
        os.symlink(self.d, os.path.join(d, "linkdir"))
        code, out = run("verify", d)
        self.assertEqual(code, 0, out); self.assertIn("skipped:", out)

if __name__ == "__main__":
    unittest.main(verbosity=2)
