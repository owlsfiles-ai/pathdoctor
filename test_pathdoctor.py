import os
import stat
import tempfile
import unittest

import pathdoctor


def make_exe(dirpath, name):
    p = os.path.join(dirpath, name)
    with open(p, "w") as f:
        f.write("#!/bin/sh\n")
    os.chmod(p, 0o755)
    return p


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.a = os.path.join(self.tmp.name, "a")
        self.b = os.path.join(self.tmp.name, "b")
        os.makedirs(self.a)
        os.makedirs(self.b)

    def tearDown(self):
        # restore perms so cleanup works
        for root, dirs, _ in os.walk(self.tmp.name):
            for d in dirs:
                os.chmod(os.path.join(root, d), 0o755)
        self.tmp.cleanup()

    def codes(self, path):
        return [f["code"] for f in pathdoctor.audit(path)["findings"]]

    def test_clean_path(self):
        make_exe(self.a, "foo")
        r = pathdoctor.audit(os.pathsep.join([self.a, self.b]))
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["executables_seen"], 1)

    def test_empty_entry_is_cwd_error(self):
        self.assertIn("empty-entry", self.codes(self.a + os.pathsep))

    def test_relative_and_dot(self):
        self.assertIn("relative-entry", self.codes("bin"))
        self.assertIn("relative-entry", self.codes("."))

    def test_unexpanded_tilde_and_var(self):
        self.assertIn("unexpanded-tilde", self.codes("~/bin"))
        self.assertIn("unexpanded-variable", self.codes("$HOME/bin"))

    def test_missing_and_not_dir(self):
        self.assertIn("missing", self.codes("/nonexistent-xyz/bin"))
        f = make_exe(self.a, "afile")
        self.assertIn("not-a-directory", self.codes(f))

    def test_duplicate_literal_and_realpath(self):
        self.assertIn("duplicate",
                      self.codes(os.pathsep.join([self.a, self.a])))
        link = os.path.join(self.tmp.name, "link")
        os.symlink(self.a, link)
        self.assertIn("duplicate-realpath",
                      self.codes(os.pathsep.join([self.a, link])))

    def test_world_writable(self):
        os.chmod(self.b, 0o777)
        self.assertIn("world-writable", self.codes(self.b))

    def test_shadowing_winner_is_first(self):
        make_exe(self.a, "python3")
        make_exe(self.b, "python3")
        make_exe(self.b, "only-b")
        r = pathdoctor.audit(os.pathsep.join([self.a, self.b]))
        self.assertEqual(len(r["shadows"]), 1)
        s = r["shadows"][0]
        self.assertEqual(s["name"], "python3")
        self.assertEqual(s["winner"], self.a)
        self.assertEqual(s["shadowed_in"], [self.b])

    def test_non_executable_not_counted(self):
        p = os.path.join(self.a, "data")
        open(p, "w").close()
        os.chmod(p, 0o644)
        r = pathdoctor.audit(self.a)
        self.assertEqual(r["executables_seen"], 0)

    def test_which(self):
        make_exe(self.a, "foo")
        make_exe(self.b, "foo")
        r = pathdoctor.which("foo", os.pathsep.join([self.a, self.b]))
        self.assertEqual(r["winner"], os.path.join(self.a, "foo"))
        self.assertEqual(len(r["all"]), 2)
        self.assertIsNone(pathdoctor.which("nope-xyz", self.a)["winner"])
        self.assertIn("note", pathdoctor.which("./foo", self.a))

    def test_share_redacts_home(self):
        home = self.tmp.name
        r = pathdoctor.redact({"x": home + "/bin"}, home)
        self.assertEqual(r["x"], "~/bin")

    def test_share_redact_respects_boundary(self):
        r = pathdoctor.redact({"x": "/home/user2/bin", "y": "/home/user"},
                              "/home/user")
        self.assertEqual(r["x"], "/home/user2/bin")
        self.assertEqual(r["y"], "~")

    def test_literal_dollar_dir_is_used_not_dead(self):
        d = os.path.join(self.tmp.name, "$tools", "bin")
        os.makedirs(d)
        make_exe(d, "foo")
        r = pathdoctor.audit(d)
        codes = {f["code"] for f in r["findings"]}
        self.assertIn("literal-dollar-dir", codes)
        self.assertNotIn("unexpanded-variable", codes)
        self.assertEqual(r["executables_seen"], 1)

    def test_unset_path_not_empty(self):
        import unittest.mock as mock
        with mock.patch.dict(os.environ, {}, clear=True):
            rc = pathdoctor.main(["--json"])
        self.assertIn(rc, (0, 1))  # defpath audited, no crash

    def test_main_exit_codes(self):
        self.assertEqual(pathdoctor.main(["--path", self.a]), 0)
        self.assertEqual(pathdoctor.main(["--path", ""]), 1)
        self.assertEqual(
            pathdoctor.main(["--path", self.a, "--which", "nope-xyz"]), 1)


if __name__ == "__main__":
    unittest.main()


class Regression012(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.a = os.path.join(self.tmp.name, "a")
        self.b = os.path.join(self.tmp.name, "b")
        os.makedirs(self.a); os.makedirs(self.b)
    def tearDown(self):
        for root, dirs, _ in os.walk(self.tmp.name):
            for d in dirs:
                os.chmod(os.path.join(root, d), 0o755)
        self.tmp.cleanup()
    def codes(self, path):
        return [f["code"] for f in pathdoctor.audit(path)["findings"]]
    def test_share_redacts_inside_detail(self):
        link = os.path.join(self.tmp.name, "link")
        os.symlink(self.a, link)
        r = pathdoctor.audit(os.pathsep.join([self.a, link]))
        red = pathdoctor.redact(r, self.tmp.name)
        self.assertNotIn(self.tmp.name, str(red))
        self.assertEqual(pathdoctor.redact({"x": "/home/user2/bin"},
                                           "/home/user")["x"],
                         "/home/user2/bin")
    def test_relative_entry_shadow_scanned(self):
        make_exe(self.b, "foo")
        cwd = os.getcwd()
        os.chdir(self.tmp.name)
        try:
            make_exe(self.tmp.name, "foo")
            r = pathdoctor.audit(os.pathsep.join([".", self.b]))
        finally:
            os.chdir(cwd)
        self.assertIn("relative-entry",
                      [f["code"] for f in r["findings"]])
        self.assertTrue(any(s["name"] == "foo" for s in r["shadows"]))
    def test_writable_ancestor(self):
        parent = os.path.join(self.tmp.name, "open")
        child = os.path.join(parent, "bin")
        os.makedirs(child)
        os.chmod(parent, 0o777)
        self.assertIn("writable-ancestor", self.codes(child))
        os.chmod(parent, 0o755)
    def test_which_directory_and_empty(self):
        self.assertFalse(pathdoctor.which(self.a, self.a)["executable"])
        self.assertFalse(pathdoctor.which("", self.a)["executable"])
        self.assertEqual(pathdoctor.main(["--path", self.a,
                                          "--which", ""]), 1)
    def test_safe_escapes_control(self):
        self.assertNotIn("\x1b", pathdoctor._safe("a\x1b[2Jb\nc"))
        self.assertNotIn("\n", pathdoctor._safe("a\nb"))
