import contextlib
import io
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from p4net.runtime.exceptions import BMv2StartupError

import firewall_runtime as runtime


class RuntimeTest(unittest.TestCase):
    def setUp(self):
        switch = SimpleNamespace(grpc_address="127.0.0.1:9559", device_id=1)
        self.network = mock.Mock()
        self.network.switch.return_value.bmv2 = switch

    def test_require_build_artifacts_before_starting(self):
        missing = runtime.ROOT / "build" / "missing-controller"
        with (
            mock.patch.object(runtime.os, "geteuid", return_value=0),
            mock.patch.object(runtime, "CONTROLLER", missing),
            mock.patch.object(runtime, "Network") as create_network,
            self.assertRaisesRegex(RuntimeError, "missing build artifact"),
            runtime.running_firewall(),
        ):
            self.fail("runtime started with missing build artifacts")
        create_network.assert_not_called()

    def test_configure_switch_uses_external_controller(self):
        for verify_only, output in (
            (False, "installed pipeline and verified 9 table entries\n"),
            (True, "verified pipeline and 9 table entries\n"),
        ):
            with self.subTest(verify_only=verify_only):
                result = subprocess.CompletedProcess([], 0, output, "")
                with mock.patch.object(runtime.subprocess, "run", return_value=result) as run:
                    self.assertEqual(
                        runtime.configure_switch(self.network, verify_only=verify_only), output
                    )
                self.assertEqual(
                    run.call_args.args[0],
                    [
                        str(runtime.CONTROLLER),
                        "-address", "127.0.0.1:9559",
                        "-device-id", "1",
                        "-p4info", str(runtime.P4INFO),
                        "-device-config", str(runtime.BMV2_JSON),
                    ] + (["-verify-only"] if verify_only else []),
                )

    def test_configure_switch_rejects_controller_failure(self):
        failure = subprocess.CompletedProcess([], 1, "", "write failed\n")
        with mock.patch.object(runtime.subprocess, "run", return_value=failure):
            with self.assertRaisesRegex(RuntimeError, "write failed"):
                runtime.configure_switch(self.network)

        with mock.patch.object(
            runtime.subprocess, "run", side_effect=subprocess.TimeoutExpired([], 20)
        ):
            with self.assertRaisesRegex(RuntimeError, "controller timed out"):
                runtime.configure_switch(self.network)

    def test_configure_hosts_sets_permanent_neighbors_and_disables_offload(self):
        hosts = [
            mock.Mock(interfaces={f"h{index}-eth0": None}) for index in range(1, 4)
        ]
        self.network.host.side_effect = hosts
        runtime.configure_hosts(self.network)

        for index, host in enumerate(hosts, start=1):
            interface = f"h{index}-eth0"
            self.assertEqual(
                host.exec.call_args_list,
                [
                    mock.call(
                        [
                            "ip", "neigh", "replace", f"10.0.{index}.254", "lladdr",
                            f"02:aa:00:00:0{index}:fe", "nud", "permanent", "dev", interface,
                        ],
                        timeout=5,
                    ),
                    mock.call(
                        [
                            "ethtool", "-K", interface, "rx", "off", "tx", "off",
                            "sg", "off", "tso", "off", "gso", "off", "gro", "off", "lro", "off",
                        ],
                        timeout=5,
                    ),
                ],
            )

    def test_runtime_removes_logs_and_stops_network_on_startup_failure(self):
        def fail_start():
            (log_dir / "s1.log").write_text("switch log details", encoding="utf-8")
            raise BMv2StartupError("switch failed")

        def create_network(*_args, **kwargs):
            nonlocal log_dir
            log_dir = Path(kwargs["log_dir"])
            self.assertTrue(kwargs["external_controller"])
            self.network.start.side_effect = fail_start
            return self.network

        log_dir = None
        with (
            mock.patch.object(runtime.os, "geteuid", return_value=0),
            mock.patch.object(runtime, "Network", side_effect=create_network),
            self.assertRaisesRegex(RuntimeError, "switch failed\nswitch log details"),
            runtime.running_firewall(),
        ):
            self.fail("runtime entered after startup failed")

        self.network.stop.assert_called_once_with()
        self.assertFalse(log_dir.exists())

    def test_runtime_reports_cleanup_and_preserves_original_failure(self):
        self.network.stop.side_effect = RuntimeError("cleanup error")
        stderr = io.StringIO()
        with (
            mock.patch.object(runtime.os, "geteuid", return_value=0),
            mock.patch.object(runtime, "Network", return_value=self.network),
            mock.patch.object(runtime, "configure_hosts"),
            mock.patch.object(runtime, "configure_switch", return_value=""),
            contextlib.redirect_stderr(stderr),
            self.assertRaisesRegex(RuntimeError, "shell error"),
            runtime.running_firewall(),
        ):
            raise RuntimeError("shell error")
        self.network.stop.assert_called_once_with()
        self.assertIn("cleanup failed: cleanup error", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
