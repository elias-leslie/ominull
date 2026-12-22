"""Check native release inputs and package labels in disposable source trees."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SITES = ("hub/cmd/main.go", "agent/linux/main.c", "agent/include/agent.h")


class ReleaseVersion(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        # Leave out the signing and compilation helpers and the real dist directory.
        for name in ("VERSION", "scripts/version.sh", "scripts/build-packages.sh", *SITES):
            destination = self.root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, destination)
        self.version = (self.root / "VERSION").read_text().strip()
        prefix, patch = self.version.rsplit(".", 1)
        self.next_version = f"{prefix}.{int(patch) + 1}"

    def run_script(self, *args, **env):
        return subprocess.run(
            ["bash", *args], cwd=self.root, env={"PATH": os.environ["PATH"], **env},
            capture_output=True, text=True,
        )

    def test_release_bump_and_matching_tag(self):
        for args in (("check",), ("bump", self.next_version), ("check", self.next_version)):
            result = self.run_script("scripts/version.sh", *args)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.run_script("scripts/version.sh", "show").stdout.strip(), self.next_version)

    def test_mismatched_label_preserves_prior_outputs(self):
        artifact = self.root / "dist" / "ominull-agent_0.0.1_amd64.deb"
        artifact.parent.mkdir()
        artifact.write_text("fixture")
        result = self.run_script("scripts/build-packages.sh", OMINULL_RELEASE_VERSION=self.next_version)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from VERSION", result.stderr)
        self.assertEqual(artifact.read_text(), "fixture")

    def test_invalid_release_cannot_change_version(self):
        for invalid in ("1.0", "1.0.0-rc1", "1.0.0\n2.0.0"):
            with self.subTest(invalid=invalid):
                result = self.run_script("scripts/version.sh", "bump", invalid)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((self.root / "VERSION").read_text().strip(), self.version)

    def test_each_embedded_version_must_match_in_full(self):
        for name in SITES:
            with self.subTest(name=name):
                site = self.root / name
                site.write_text(site.read_text().replace(f'"{self.version}"', f'"{self.version}-old"'))
                result = self.run_script("scripts/build-packages.sh")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stdout)
                result = self.run_script("scripts/version.sh", "bump", self.version)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class HubInputBootstrap(unittest.TestCase):
    def test_missing_vendor_keeps_cargo_config_on_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            crate = root / "agent/hubinput"
            config = crate / ".cargo/config.toml"
            backup = crate / ".cargo/config.toml.off"
            config.parent.mkdir(parents=True)
            config.write_text("offline config")
            backup.write_text("existing backup")
            script = root / "scripts/build-hub-input.sh"
            script.parent.mkdir()
            shutil.copy(ROOT / "scripts/build-hub-input.sh", script)

            cargo = script.parent / "cargo"
            cargo.write_text('#!/bin/sh\necho "$PWD" >&2\necho "cargo $*" >&2\nexit 23\n')
            cargo.chmod(0o755)
            env = {"PATH": f"{script.parent}:{os.environ['PATH']}"}
            command = "cargo vendor --locked --manifest-path agent/hubinput/Cargo.toml agent/hubinput/vendor"
            local = subprocess.run(["bash", script], cwd=crate, env=env, capture_output=True, text=True)
            self.assertEqual(local.returncode, 1)
            self.assertIn(command, local.stderr)

            ci = subprocess.run(["bash", script], cwd=crate, env={**env, "CI": "true"}, capture_output=True, text=True)
            self.assertEqual(ci.returncode, 23, ci.stderr)
            self.assertEqual(ci.stderr.splitlines(), [str(root), command + " --quiet"])
            self.assertEqual(config.read_text(), "offline config")
            self.assertEqual(backup.read_text(), "existing backup")


if __name__ == "__main__":
    unittest.main()
