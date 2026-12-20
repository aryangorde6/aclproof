"""Guards on the shape of the project rather than on any one answer.

Two promises are easy to break by accident and would not fail any other test: the
engine and the checker stay independent, and one command runs the whole suite.
"""

import ast
import os
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(REPO_ROOT, "aclproof")
TESTS = os.path.join(REPO_ROOT, "tests")

# What each half may not import. The command line is off limits too: it is the
# only place where the two meet.
FORBIDDEN = {
    "engine": ("aclproof.checker", "aclproof.cli"),
    "checker": ("aclproof.engine", "aclproof.cli"),
}
DYNAMIC_IMPORTS = {"__import__", "importlib", "runpy", "exec", "eval"}

# The suite may grow but never shrink unnoticed. Raise this when tests are added.
FEWEST_TESTS = 327


def dotted_name(path):
    return os.path.relpath(path, REPO_ROOT)[: -len(".py")].replace(os.sep, ".")


def read(path):
    with open(path, encoding="utf-8") as stream:
        return stream.read()


def python_files(folder):
    for path, _, names in os.walk(folder):
        for name in sorted(names):
            if name.endswith(".py"):
                yield os.path.join(path, name)


def imported_modules(name, source):
    """Every module a file can reach by name, with relative imports made absolute.

    `name` is the file's own dotted name, such as "aclproof.engine.parser".
    """
    parts = name.split(".")
    for node in ast.walk(ast.parse(source, filename=name)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom):
            base = parts[: len(parts) - node.level] if node.level else []
            module = ".".join(base + ([node.module] if node.module else []))
            yield module
            for alias in node.names:
                yield f"{module}.{alias.name}"
        elif isinstance(node, ast.Name) and node.id in DYNAMIC_IMPORTS:
            yield node.id


def reaches(module, target):
    return module == target or module.startswith(target + ".")


class Independence(unittest.TestCase):
    def test_both_halves_are_present(self):
        for half in FORBIDDEN:
            with self.subTest(half=half):
                self.assertTrue(list(python_files(os.path.join(PACKAGE, half))))

    def test_neither_half_imports_the_other(self):
        for half, forbidden in FORBIDDEN.items():
            for path in python_files(os.path.join(PACKAGE, half)):
                for module in imported_modules(dotted_name(path), read(path)):
                    with self.subTest(file=dotted_name(path), module=module):
                        self.assertFalse(any(reaches(module, f) for f in forbidden))
                        self.assertNotIn(module.split(".")[0], DYNAMIC_IMPORTS)

    def test_every_way_of_importing_the_other_half_is_seen(self):
        # Guards the guard: each line would break the promise from inside the engine.
        for line, module in (
            ("import aclproof.checker", "aclproof.checker"),
            ("from aclproof import checker", "aclproof.checker"),
            ("from ..checker import verify", "aclproof.checker"),
            ("from .. import checker", "aclproof.checker"),
            ("__import__('aclproof.checker')", "__import__"),
        ):
            with self.subTest(line=line):
                self.assertIn(module, set(imported_modules("aclproof.engine.example", line)))


class OneCommandRunsEverything(unittest.TestCase):
    """`python3 -m unittest` silently skips a test folder that has no `__init__.py`."""

    def test_every_test_folder_is_a_package(self):
        for path, _, names in os.walk(TESTS):
            if any(name.endswith(".py") for name in names):
                with self.subTest(folder=os.path.relpath(path, REPO_ROOT)):
                    self.assertIn("__init__.py", names)

    def test_every_test_file_is_found_and_the_suite_has_not_shrunk(self):
        loader = unittest.TestLoader()
        suite = loader.discover(REPO_ROOT, top_level_dir=REPO_ROOT)
        self.assertEqual(loader.errors, [])
        ids = [case.id() for case in flatten(suite)]
        for path in python_files(TESTS):
            name = dotted_name(path)
            if os.path.basename(path).startswith("test"):
                with self.subTest(file=name):
                    self.assertTrue(any(i.startswith(name + ".") for i in ids))
        self.assertGreaterEqual(len(ids), FEWEST_TESTS)


def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


if __name__ == "__main__":
    unittest.main()
