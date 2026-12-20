"""The README is checked like code: its commands are run and its claims are looked up."""

import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.test_boundary import REPO_ROOT, flatten

SKIPPED_FILES = shutil.ignore_patterns(".git", "__pycache__")


def read_readme():
    with open(os.path.join(REPO_ROOT, "README.md"), encoding="utf-8") as stream:
        return stream.read()


def table(readme, heading):
    """The rows of the first table under a heading, each as a list of cells."""
    section = readme.split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]
    rows = [line for line in section.splitlines() if line.startswith("|")]
    return [[cell.strip() for cell in row.strip("|").split("|")] for row in rows[2:]]


class Readme(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = read_readme()
        # A copy, so that a command on the page cannot change the repository.
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.copy = os.path.join(folder.name, "aclproof")
        shutil.copytree(REPO_ROOT, cls.copy, ignore=SKIPPED_FILES)
        suite = unittest.TestLoader().discover(REPO_ROOT, top_level_dir=REPO_ROOT)
        cls.test_ids = [case.id() for case in flatten(suite)]

    def run_command(self, command):
        program, *arguments = shlex.split(command)
        self.assertEqual(program, "python3")
        return subprocess.run(
            [sys.executable, *arguments], cwd=self.copy, capture_output=True, text=True, timeout=30
        )

    def test_every_command_prints_what_the_page_shows(self):
        blocks = re.findall(r"```console\n(.*?)```", self.readme, flags=re.DOTALL)
        self.assertGreaterEqual(len(blocks), 4)
        for block in blocks:
            result = None
            for step in re.split(r"^\$ ", block, flags=re.MULTILINE)[1:]:
                command, _, shown = step.partition("\n")
                with self.subTest(command=command):
                    if command == "echo $?":
                        self.assertEqual(shown, f"{result.returncode}\n")
                        continue
                    result = self.run_command(command)
                    # A terminal shows warnings first, because they are written first.
                    self.assertEqual(result.stderr + result.stdout, shown)

    def test_the_forged_proof_is_the_real_one_with_another_ending(self):
        files = "examples/old.acl examples/new.acl examples/ticket.txt"
        self.run_command(f"python3 -m aclproof check {files} --proof my.proof")
        proofs = []
        for name in ("my.proof", "examples/forged.proof"):
            with open(os.path.join(self.copy, name), encoding="ascii") as stream:
                proofs.append(stream.read())
        body, _, ending = proofs[0].partition('["witness"')
        self.assertIn('["summary","MISSING+UNEXPECTED",', ending)
        self.assertEqual(proofs[1], body + '["summary","EXACT",false,14,0,0]\n["end"]\n')

    def test_every_broken_file_gets_the_answer_in_the_table(self):
        rows = table(self.readme, "Try to break it")
        self.assertGreaterEqual(len(rows), 9)
        for path, _, answer in rows:
            path, answer = path.strip("`"), answer.strip("`")
            with self.subTest(path=path):
                if not os.path.exists(os.path.join(self.copy, path)):
                    self.assertEqual(path, "/dev/zero")  # not on Windows
                    continue
                result = self.run_command(f"python3 -m aclproof decide {path} examples/packet.txt")
                self.assertEqual((result.returncode, result.stdout), (2, ""))
                first, *hints = result.stderr.splitlines()
                self.assertEqual((first, len(hints)), (answer, path.endswith("port-name.acl")))
                for hint in hints:
                    self.assertIn(f"The port name also gets a second line, `{hint}`.", self.readme)

    def test_every_claim_names_tests_that_exist(self):
        rows = table(self.readme, "Claims and their tests")
        self.assertGreaterEqual(len(rows), 16)
        for claim, names in rows:
            names = re.findall(r"`([^`]+)`", names)
            with self.subTest(claim=claim):
                self.assertTrue(names)
                for name in names:
                    matching = [i for i in self.test_ids if i == name or i.startswith(name + ".")]
                    self.assertTrue(matching, name)

    def test_the_number_of_tests_is_right(self):
        shown = re.search(r"There are (\d+) tests", self.readme).group(1)
        self.assertEqual(int(shown), len(self.test_ids))

    def test_every_linked_file_exists(self):
        for target in re.findall(r"\]\((?!https?:)([^)#]+)", self.readme):
            with self.subTest(target=target):
                self.assertTrue(os.path.exists(os.path.join(REPO_ROOT, target)))

    def test_the_lists_on_the_page_are_the_example_files(self):
        blocks = re.findall(r"```\n(.*?)```", self.readme, flags=re.DOTALL)
        for name in ("ticket.txt", "new.acl"):
            with self.subTest(name=name):
                with open(os.path.join(REPO_ROOT, "examples", name), encoding="ascii") as stream:
                    self.assertIn(stream.read(), blocks)


if __name__ == "__main__":
    unittest.main()
