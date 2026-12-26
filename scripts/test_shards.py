import contextlib
import io
import pathlib
import tempfile
import unittest

import shards


def line(label, state="active", machines=1):
    return f"{label}\t{state}\thttps://{label}.t3.example.com\tid\t{machines}\n"


class Shards(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.lists = pathlib.Path(directory.name)
        self.save("syd1", line("andy", machines=3) + line("bea"))
        self.save("fra1", line("carl", machines=2))
        self.save("iad1", "There are no tenants yet.\n")

    def save(self, name, text):
        (self.lists / f"{name}.txt").write_text(text)

    def run_it(self, command, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = shards.main([command, str(self.lists), *arguments])
        return code, (out.getvalue() + err.getvalue()).strip()

    def test_a_customer_is_found_by_every_name_of_theirs(self):
        for name in (
            "andy",
            "andy.t3.example.com",
            "mac--andy",
            "https://mac--andy.t3.example.com:8443/x",
            "mac.andy.t3.example.com",
        ):
            code, said = self.run_it("show", name)
            self.assertEqual(code, 0, name)
            self.assertTrue(said.startswith("andy\tsyd1\tactive\t"), said)
        # One that its relay cannot open still lives there.
        self.save("syd1", line("andy", "not-open", 3))
        code, said = self.run_it("show", "mac--andy")
        self.assertTrue(said.startswith("andy\tsyd1\tnot-open\t"), said)
        # A machine may be called what a customer is called.
        code, said = self.run_it("show", "bea.andy.t3.example.com")
        self.assertTrue(said.startswith("andy\t"), said)
        for name in ("andy.elsewhere.example.com", "mac--andy.elsewhere.example.com"):
            self.assertEqual(self.run_it("show", name)[0], 2, name)
        code, said = self.run_it("show", "zoe")
        self.assertEqual((code, said), (2, "shards.py: no shard has zoe"))

    def test_a_new_customer_goes_where_the_fewest_machines_are(self):
        self.assertEqual(self.run_it("pick"), (0, "iad1"))
        self.assertEqual(self.run_it("pick", "--closed", "iad1"), (0, "fra1"))
        # Those who left count for nothing.
        self.save("fra1", line("carl", "exported", 9) + line("dan", machines=1))
        self.assertEqual(self.run_it("pick", "--closed", "iad1"), (0, "fra1"))
        closed = [part for name in ("iad1", "fra1", "syd1") for part in ("--closed", name)]
        self.assertEqual(self.run_it("pick", *closed)[0], 2)
        self.assertEqual(self.run_it("pick", "--closed", "typo")[0], 2)

    def test_the_front_can_be_rebuilt_and_compared(self):
        code, said = self.run_it("front")
        self.assertEqual((code, said), (0, "andy syd1\nbea syd1\ncarl fra1"))
        front = self.lists / "front"
        front.write_text(said)
        self.assertEqual(self.run_it("check", "--front", str(front))[0], 0)
        front.write_text("andy fra1\ncarl fra1\ngone syd1\n")
        code, said = self.run_it("check", "--front", str(front))
        self.assertEqual(code, 1)
        self.assertEqual(
            said.splitlines(),
            [
                "andy is on syd1, and the front sends them to fra1",
                "bea is on syd1, and the front sends them to nowhere",
                "the front sends gone to syd1, and no shard has them",
            ],
        )
        front.write_text("andy fra1\nandy syd1\n")
        self.assertEqual(self.run_it("check", "--front", str(front))[0], 2)

    def test_a_customer_on_two_shards_or_none_is_reported(self):
        self.assertEqual(self.run_it("check")[0], 0)
        self.save("fra1", line("andy", "suspended") + line("carl", "exported"))
        code, said = self.run_it("check")
        self.assertEqual(code, 1)
        self.assertIn("andy is on fra1 and syd1", said)
        self.assertIn("carl left fra1 and arrived nowhere", said)
        # Nothing in front is told a guess.
        self.assertEqual(self.run_it("front"), (0, "bea syd1"))
        # A finished move is no trouble.
        self.save("fra1", line("andy", "exported"))
        self.assertEqual(self.run_it("check")[0], 0)

    def test_other_files_are_refused(self):
        self.save("syd1", "andy active\n")
        self.assertEqual(self.run_it("pick")[0], 2)
        for file in self.lists.iterdir():
            file.unlink()
        self.assertEqual(self.run_it("pick")[0], 2)


if __name__ == "__main__":
    unittest.main()
