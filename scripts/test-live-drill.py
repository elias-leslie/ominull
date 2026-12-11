#!/usr/bin/env python3
"""Known-off drill dependencies skip; failures on running machines still fail."""
import contextlib
import importlib.util
import io
import itertools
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

        def request(*args, **kwargs):
            if inventory_error or (recheck_error and running.called):
                raise RuntimeError("power state unavailable")
            body = {"items": [
                {"machine": "hub-test", "node": "pve-test", "vmid": 100, "kind": "ct", "state": hub},
                {"machine": "other-hub", "node": "other", "vmid": 100, "kind": "ct", "state": "stopped"},
                {"machine": "other-ct", "node": "pve-test", "vmid": 101, "kind": "ct", "state": "stopped"},
                {"machine": "lab-vm", "node": "pve-test", "vmid": 100, "kind": "vm", "state": "stopped"},
            ], "failure": None}
            return io.BytesIO(json.dumps(body).encode())

        output = io.StringIO()
        with mock.patch.object(drill.sys, "argv", ["live-drill.py"]), \
                mock.patch.object(drill, "load_config", return_value=CFG), \
                mock.patch.object(drill.subprocess, "run", side_effect=command), \
                mock.patch.object(drill.urllib.request, "urlopen", side_effect=request), \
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
                self.assertIn("interrupted", status[1])
                self.assertIn("skipped:", output)
                running.assert_called_once()


class FreshPower(unittest.TestCase):
    def test_power_decisions_use_fresh_guest_state_instead_of_cli_cache(self):
        for cached, fresh in (("running", "stopped"), ("stopped", "running")):
            with self.subTest(cached=cached, fresh=fresh):
                def command(argv, **kwargs):
                    body = {"rows": []} if argv[0] == "st" else {"machines": [
                        {"name": "hub-test", "guest": {"node": "pve-test", "kind": "ct", "vmid": 100, "state": cached}},
                    ]}
                    return subprocess.CompletedProcess(argv, 0, json.dumps(body), "")

                body = {"items": [{"machine": "hub-test", "node": "pve-test", "kind": "ct", "vmid": 100, "state": fresh}], "failure": None}
                with mock.patch.object(drill.subprocess, "run", side_effect=command), \
                        mock.patch.object(drill.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(body).encode())) as request:
                    reason = drill.off_dependency(CFG)
                self.assertEqual(reason is not None, fresh == "stopped")
                self.assertIn("/api/machines/guests?fresh=1", request.call_args.args[0])

    def test_failed_or_unknown_fresh_inventory_never_counts_as_off(self):
        stopped = {"machine": "hub-test", "node": "pve-test", "kind": "ct", "vmid": 100, "state": "stopped"}
        for body in (None, {}, {"items": None}, {"items": [stopped], "failure": "read failed"},
                     {"items": [{**stopped, "state": "down"}], "failure": None}):
            with self.subTest(body=body), \
                    mock.patch.object(drill.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '{"rows":[]}', "")), \
                    mock.patch.object(drill.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(body).encode())):
                self.assertIsNone(drill.off_dependency(CFG))


class Lifecycle(unittest.TestCase):
    def invoke(self, *, initial_vm="running", guest_off=False, start_error=False, wait_off=False,
               cleanup_off=False, cleanup_error=False, paging_failure=False, restart_during_cleanup=False,
               hub_off_with_guest=False, reverse_inventory=False):
        cfg = {**CFG, "hub_base_url": "https://hub.example.invalid", "drill": {
            "vm": 900, "endpoint": "linux-lab-guest", "lab_decoy": "10.0.0.177", "scan_target": "10.0.0.88",
            "decoy_name": "decoy.example.invalid", "upload_url": "https://echo.example.invalid/post",
            "key_file": "/private/test.key", "ca_file": "/private/test-ca.crt",
        }}
        power = {"hub": "running", "vm": initial_vm}
        calls = []
        lookup = []

        def guests():
            items = [
                {"machine": "hub-test", "node": "pve-test", "kind": "ct", "vmid": 100, "state": power["hub"]},
                {"machine": "lab-test", "node": "pve-test", "kind": "vm", "vmid": 900, "state": power["vm"]},
            ]
            return list(reversed(items)) if reverse_inventory else items

        def request(*args, **kwargs):
            return io.BytesIO(json.dumps({"items": guests(), "failure": None}).encode())

        def command(argv, **kwargs):
            if argv[0] == "st":
                return subprocess.CompletedProcess(argv, 0, '{"rows":[]}', "")
            if argv == ["aico", "machines", "--json"]:
                body = {"machines": [{"name": g["machine"], "guest": g} for g in guests()]}
                return subprocess.CompletedProcess(argv, 0, json.dumps(body), "")
            if argv[:3] == ["aico", "vm", "start"]:
                calls.append("start")
                if start_error:
                    raise RuntimeError("startup failed")
                power["vm"] = "running"
            elif argv[:3] == ["aico", "vm", "shutdown"]:
                calls.append("shutdown")
                power["vm"] = "stopped"
            else:
                raise AssertionError(f"unexpected command: {argv}")
            return subprocess.CompletedProcess(argv, 0, "", "")

        def guest(*args, **kwargs):
            if guest_off:
                power["vm"] = "stopped"
                if hub_off_with_guest:
                    power["hub"] = "stopped"
                raise RuntimeError("guest stopped during command")
            return "10.0.0.200\n"

        def wait(*args):
            if wait_off:
                power["vm"] = "stopped"
                raise RuntimeError("agent stopped during startup")

        def cleanup(*args):
            calls.append("cleanup")
            if restart_during_cleanup:
                power["vm"] = "running"
            if cleanup_off:
                power["hub"] = "stopped"
            if cleanup_error or cleanup_off:
                raise RuntimeError("cleanup write failed")

        def findings(*args):
            return [
                {"anomaly_type": kind, "endpoint_id": "linux-lab-guest", "dst_ip": ip,
                 "process_path": "/usr/bin/curl", "ev": {"class": "page", "incident": "inc-test", "domain": domain}}
                for kind, ip, domain in (
                    ("DECOY_TOUCH", "10.0.0.177", ""), ("PORT_SCAN_RECON", "10.0.0.88", ""),
                    ("NEW_PLACE_UPLOAD", "10.0.0.200", ""), ("DECOY_TOUCH", "", lookup[0]),
                )
            ]

        hub = mock.Mock()
        hub.call.return_value = {"tuning": {"new_dest_upload_mb": 1}}
        hub.findings_since.side_effect = findings
        output = io.StringIO()
        with mock.patch.object(drill.sys, "argv", ["live-drill.py"]), \
                mock.patch.object(drill, "load_config", return_value=cfg), \
                mock.patch.object(drill.subprocess, "run", side_effect=command), \
                mock.patch.object(drill.urllib.request, "urlopen", side_effect=request), \
                mock.patch.object(drill, "Hub", return_value=hub), \
                mock.patch.object(drill, "vm_running", return_value=initial_vm == "running"), \
                mock.patch.object(drill, "wait_agent", side_effect=wait), \
                mock.patch.object(drill, "guest", side_effect=guest), \
                mock.patch.object(drill.socket, "getaddrinfo", side_effect=lambda name, port: lookup.append(name)), \
                mock.patch.object(drill, "phone_state", return_value="no notice" if paging_failure else "sent"), \
                mock.patch.object(drill, "clean_up", side_effect=cleanup), \
                mock.patch.object(drill, "WAIT_FINDINGS_S", 0), \
                mock.patch.object(drill.time, "monotonic", side_effect=itertools.count()), \
                mock.patch.object(drill.time, "sleep"), \
                mock.patch.object(drill, "post_status") as status, \
                contextlib.redirect_stdout(output):
            code = drill.main()
        return code, status.call_args.args, output.getvalue(), calls

    def test_lab_vm_powered_off_during_execution_is_interrupted(self):
        code, status, _, _ = self.invoke(guest_off=True)
        self.assertEqual(code, 0)
        self.assertEqual(status[0], "off")
        self.assertIn("interrupted", status[1])
        self.assertIn("lab-test", status[1])
        self.assertIn("guest stopped during command", status[1])

    def test_routine_shutdown_does_not_hide_a_real_paging_failure(self):
        code, status, _, calls = self.invoke(initial_vm="stopped", paging_failure=True)
        self.assertEqual(code, 1)
        self.assertEqual(status[0], "failed")
        self.assertIn("no notice", status[1])
        self.assertEqual(calls, ["start", "cleanup", "shutdown"])

    def test_startup_failure_is_not_an_external_stop(self):
        code, status, _, calls = self.invoke(initial_vm="stopped", start_error=True)
        self.assertEqual(code, 1)
        self.assertEqual(status[0], "failed")
        self.assertIn("startup failed", status[1])
        self.assertEqual(calls, ["start"])

    def test_external_stop_relinquishes_shutdown_of_a_restarted_vm(self):
        code, status, _, calls = self.invoke(initial_vm="stopped", guest_off=True, restart_during_cleanup=True)
        self.assertEqual(code, 0)
        self.assertEqual(status[0], "off")
        self.assertEqual(calls, ["start", "cleanup"])

    def test_simultaneous_hub_and_vm_stop_relinquishes_shutdown_in_either_order(self):
        for reverse_inventory in (False, True):
            with self.subTest(reverse_inventory=reverse_inventory):
                code, status, _, calls = self.invoke(initial_vm="stopped", guest_off=True, hub_off_with_guest=True,
                                                     restart_during_cleanup=True, reverse_inventory=reverse_inventory)
                self.assertEqual(code, 0)
                self.assertEqual(status[0], "off")
                self.assertEqual(calls, ["start", "cleanup"])

    def test_lab_vm_powered_off_while_waiting_for_agent_is_interrupted(self):
        code, status, _, _ = self.invoke(initial_vm="stopped", wait_off=True)
        self.assertEqual(code, 0)
        self.assertEqual(status[0], "off")
        self.assertIn("interrupted", status[1])
        self.assertIn("agent stopped during startup", status[1])

    def test_poweroff_during_cleanup_keeps_phone_evidence_and_warning(self):
        code, status, _, _ = self.invoke(cleanup_off=True)
        self.assertEqual(code, 0)
        self.assertEqual(status[0], "off")
        self.assertIn("interrupted", status[1])
        self.assertIn("decoy touch: sent", status[1])
        self.assertIn("cleanup write failed", status[1])
        self.assertNotIn("not tested", status[1])

    def test_cleanup_error_on_running_machines_still_fails(self):
        code, status, _, _ = self.invoke(cleanup_error=True)
        self.assertEqual(code, 1)
        self.assertEqual(status[0], "failed")
        self.assertIn("cleanup write failed", status[1])


if __name__ == "__main__":
    unittest.main()
