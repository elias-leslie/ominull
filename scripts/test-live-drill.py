#!/usr/bin/env python3
"""Known-off drill dependencies skip; failures on running machines still fail."""
import contextlib
import importlib.util
import io
import json
import subprocess
import unittest
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("live_drill", Path(__file__).with_name("live-drill.py"))
assert spec and spec.loader
drill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drill)

CFG = {"ssh_alias": "pve-test", "proxmox_node": "pve-test", "lxc_id": 100, "drill": {}}


class Availability(unittest.TestCase):
    def invoke(self, *, parent="ok", hub="running", result=None, error=None, off_during_run=False,
               inventory_error=False, recheck_error=False):
        running = mock.Mock(side_effect=error, return_value=result or (True, "Drill passed"))

        def command(argv, **kwargs):
            if inventory_error or (recheck_error and running.called):
                raise RuntimeError("power state unavailable")
            if argv[0] == "st":
                state = "off" if off_during_run and running.called else parent
                body = {"rows": [{"machine": "pve-test", "state": "ok", "shown": state}]}
            elif argv == ["aico", "machines", "--json"]:
                body = {"machines": [
                    {"name": "hub-test", "guest": {"vmid": 100, "node": "pve-test", "kind": "ct", "state": hub}},
                    # A stopped guest on a different node must not suppress a real failure.
                    {"name": "other-hub", "guest": {"vmid": 100, "node": "other", "kind": "ct", "state": "stopped"}},
                    {"name": "other-ct", "guest": {"vmid": 101, "node": "pve-test", "kind": "ct", "state": "stopped"}},
                    {"name": "lab-vm", "guest": {"vmid": 100, "node": "pve-test", "kind": "vm", "state": "stopped"}},
                ]}
            else:
                raise AssertionError(f"unexpected command: {argv}")
            return subprocess.CompletedProcess(argv, 0, json.dumps(body), "")

        output = io.StringIO()
        with mock.patch.object(drill.sys, "argv", ["live-drill.py"]), \
                mock.patch.object(drill, "load_config", return_value=CFG), \
                mock.patch.object(drill.subprocess, "run", side_effect=command), \
                mock.patch.object(drill, "run", running), \
                mock.patch.object(drill, "post_status") as status, \
                contextlib.redirect_stdout(output):
            code = drill.main()
        return code, status.call_args.args, output.getvalue(), running

    def test_powered_off_parent_skips_before_ssh_or_vm_start(self):
        code, status, output, running = self.invoke(parent="off")
        self.assertEqual(code, 0)
        self.assertEqual(status[0], "off")
        self.assertIn("pve-test", status[1])
        self.assertIn("not tested", status[1])
        self.assertIn("skipped:", output)
        running.assert_not_called()

    def test_stopped_hub_skips_before_reading_credentials_or_starting_guest(self):
        code, status, output, running = self.invoke(hub="stopped")
        self.assertEqual(code, 0)
        self.assertEqual(status[0], "off")
        self.assertIn("hub-test", status[1])
        self.assertIn("not tested", status[1])
        self.assertIn("skipped:", output)
        running.assert_not_called()

    def test_running_dependencies_still_run_the_drill(self):
        code, status, output, running = self.invoke()
        self.assertEqual(code, 0)
        self.assertEqual(status[:2], ("ok", "Drill passed"))
        self.assertIn("ok:", output)
        running.assert_called_once_with(CFG, False)

    def test_unreachable_running_or_unknown_parent_is_still_a_failure(self):
        for parent in ("ok", "unknown"):
            with self.subTest(parent=parent):
                code, status, output, running = self.invoke(parent=parent, error=RuntimeError("ssh pve-test: No route to host"))
                self.assertEqual(code, 1)
                self.assertEqual(status[0], "failed")
                self.assertIn("No route to host", status[1])
                self.assertIn("failed:", output)
                running.assert_called_once()

    def test_online_authentication_and_paging_failures_still_fail(self):
        for options in ({"error": RuntimeError("Permission denied")}, {"result": (False, "no phone notice")}):
            with self.subTest(options=options):
                code, status, _, running = self.invoke(**options)
                self.assertEqual(code, 1)
                self.assertEqual(status[0], "failed")
                running.assert_called_once()

    def test_unknown_hub_state_does_not_hide_a_failure(self):
        code, status, _, running = self.invoke(hub="unknown", error=RuntimeError("connection refused"))
        self.assertEqual(code, 1)
        self.assertEqual(status[0], "failed")
        self.assertIn("connection refused", status[1])
        running.assert_called_once()

    def test_power_state_lookup_failure_is_not_a_skip(self):
        code, status, _, running = self.invoke(inventory_error=True)
        self.assertEqual(code, 1)
        self.assertEqual(status[0], "failed")
        self.assertIn("power state unavailable", status[1])
        running.assert_not_called()

    def test_failed_power_recheck_preserves_the_drill_failure(self):
        code, status, _, running = self.invoke(recheck_error=True, error=RuntimeError("original drill failure"))
        self.assertEqual(code, 1)
        self.assertEqual(status[0], "failed")
        self.assertIn("original drill failure", status[1])
        running.assert_called_once()

    def test_powered_off_mid_drill_is_a_skip(self):
        for options in ({"error": RuntimeError("ssh pve-test: No route to host")}, {"result": (False, "no finding")}):
            with self.subTest(options=options):
                code, status, output, running = self.invoke(off_during_run=True, **options)
                self.assertEqual(code, 0)
                self.assertEqual(status[0], "off")
                self.assertIn("not tested", status[1])
                self.assertIn("skipped:", output)
                running.assert_called_once()


if __name__ == "__main__":
    unittest.main()
