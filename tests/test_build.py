"""Release provenance checks, without building or publishing a package."""

import importlib.util
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

os.environ.setdefault("AAMIO_DOTNET", "dotnet")
spec = importlib.util.spec_from_file_location("release_build", Path(__file__).resolve().parents[1] / "tools" / "build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


class ReleaseTreeTests(unittest.TestCase):
    def test_dirty_tree_cannot_pack(self):
        for status in (" M src/Aamio/Client.cs\n", "?? forgotten.txt\n", "M  README.md\n"):
            with self.subTest(status=status), patch.object(build.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, status, "")) as run:
                with self.assertRaisesRegex(SystemExit, "working-tree changes"):
                    build.release_commit()
                self.assertEqual(run.call_count, 1)

    def test_unreadable_git_state_cannot_pack(self):
        with patch.object(build.subprocess, "run", return_value=subprocess.CompletedProcess([], 128, "", "not a repository")):
            with self.assertRaisesRegex(SystemExit, "could not be checked"):
                build.release_commit()

    def test_clean_tree_uses_exact_head(self):
        with patch.object(build.subprocess, "run", side_effect=[subprocess.CompletedProcess([], 0, "", ""), subprocess.CompletedProcess([], 0, "a" * 40 + "\n", "")]):
            self.assertEqual(build.release_commit(), "a" * 40)

    def test_pack_checks_tree_before_calling_build(self):
        with patch.object(build, "release_commit", side_effect=SystemExit("dirty")), patch.object(build, "run") as run:
            with self.assertRaises(SystemExit):
                build.pack()
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
