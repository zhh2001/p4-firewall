import contextlib
import importlib.util
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "mininet" / "run.py"


def load_runner():
    spec = importlib.util.spec_from_file_location("firewall_runner", RUNNER)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {RUNNER}")
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(RUNNER.parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


class RuntimeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = load_runner()

    def test_readiness_timeout_argument_must_be_positive(self):
        self.assertEqual(self.runner.parse_args([]).readiness_timeout, 5.0)
        for value in ("0", "inf", "nan"):
            with self.subTest(value=value), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    self.runner.parse_args(["--readiness-timeout", value])

    def test_runtime_inputs_require_switch_and_build_artifacts(self):
        with mock.patch.object(self.runner.shutil, "which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "is not installed"):
                self.runner.runtime_inputs()

        missing = ROOT / "build" / "missing-controller"
        with (
            mock.patch.object(
                self.runner.shutil, "which", return_value="/usr/bin/simple_switch_grpc"
            ),
            mock.patch.object(self.runner, "CONTROLLER", missing),
        ):
            with self.assertRaisesRegex(RuntimeError, "missing build artifact"):
                self.runner.runtime_inputs()

    def test_wait_for_p4runtime_reports_exit_and_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "switch.log"
            log_path.write_text("startup failed\n", encoding="utf-8")
            stopped = SimpleNamespace(
                _process=SimpleNamespace(poll=lambda: 7, returncode=7),
                log_path=log_path,
            )
            with self.assertRaisesRegex(RuntimeError, "exited with 7"):
                self.runner.wait_for_p4runtime(stopped, 1)

            running = SimpleNamespace(
                _process=SimpleNamespace(poll=lambda: None),
                log_path=log_path,
            )
            refused = ConnectionRefusedError("connection refused")
            with (
                mock.patch.object(
                    self.runner.time,
                    "monotonic",
                    side_effect=(0.0, 0.0, 1.0),
                ),
                mock.patch.object(
                    self.runner.socket,
                    "create_connection",
                    side_effect=refused,
                ),
                mock.patch.object(self.runner.time, "sleep"),
            ):
                with self.assertRaisesRegex(RuntimeError, "did not become ready"):
                    self.runner.wait_for_p4runtime(running, 0.5)

    def test_install_pipeline_checks_controller_result(self):
        success = subprocess.CompletedProcess(
            [], 0, "installed pipeline and verified 9 table entries\n", ""
        )
        with mock.patch.object(
            self.runner.subprocess, "run", return_value=success
        ) as run:
            self.assertEqual(self.runner.install_pipeline(), success.stdout)
        command = run.call_args.args[0]
        self.assertEqual(command[0], str(self.runner.CONTROLLER))
        self.assertIn("127.0.0.1:9559", command)

        failure = subprocess.CompletedProcess([], 1, "", "write failed\n")
        with mock.patch.object(self.runner.subprocess, "run", return_value=failure):
            with self.assertRaisesRegex(RuntimeError, "write failed"):
                self.runner.install_pipeline()

    def test_cleanup_falls_back_when_mininet_stop_fails(self):
        link = mock.Mock()
        switch_process = mock.Mock()
        switch_process.poll.return_value = None
        switch_shell = mock.Mock()
        switch_shell.poll.return_value = None
        switch = SimpleNamespace(
            name="s1",
            _process=switch_process,
            shell=switch_shell,
            stop=mock.Mock(),
            terminate=mock.Mock(),
        )
        host_shell = mock.Mock()
        host_shell.poll.return_value = None
        host = SimpleNamespace(name="h1", shell=host_shell, terminate=mock.Mock())
        net = SimpleNamespace(
            links=[link],
            switches=[switch],
            hosts=[host],
            stop=mock.Mock(side_effect=RuntimeError("stop failed")),
        )

        with (
            mock.patch.object(self.runner, "interface_exists", return_value=False),
            mock.patch.object(self.runner, "port_is_available", return_value=True),
        ):
            errors = self.runner.cleanup_runtime(net)
            second_cleanup = self.runner.cleanup_runtime(net)

        self.assertEqual(errors, ["stop Mininet: stop failed"])
        self.assertEqual(second_cleanup, [])
        link.stop.assert_called_once_with()
        switch.stop.assert_called_once_with()
        switch.terminate.assert_called_once_with()
        host.terminate.assert_called_once_with()
        switch_process.poll.assert_called_once_with()
        switch_process.terminate.assert_called_once_with()
        switch_process.wait.assert_called_once_with(timeout=1)
        switch_shell.poll.assert_called_once_with()
        switch_shell.terminate.assert_called_once_with()
        switch_shell.wait.assert_called_once_with(timeout=1)
        host_shell.poll.assert_called_once_with()
        host_shell.terminate.assert_called_once_with()
        host_shell.wait.assert_called_once_with(timeout=1)

    def test_cleanup_reports_remaining_interfaces_and_ports(self):
        net = SimpleNamespace(links=[], switches=[], hosts=[], stop=mock.Mock())
        with (
            mock.patch.object(
                self.runner,
                "interface_exists",
                side_effect=lambda interface: interface == "h1-eth0",
            ),
            mock.patch.object(self.runner, "port_is_available", return_value=False),
            mock.patch.object(self.runner.time, "monotonic", side_effect=(0.0, 3.0)),
        ):
            errors = self.runner.cleanup_runtime(net)

        self.assertEqual(len(errors), 1)
        self.assertIn("interfaces: h1-eth0", errors[0])
        self.assertIn("ports: 9559, 9090", errors[0])

    def test_runtime_cleanup_error_does_not_mask_cli_failure(self):
        net = mock.MagicMock()
        cleanup_errors = ["stop Mininet: cleanup failed"]
        stderr = io.StringIO()
        with (
            mock.patch.object(self.runner.os, "geteuid", return_value=0),
            mock.patch.object(
                self.runner,
                "runtime_inputs",
                return_value="/usr/bin/simple_switch_grpc",
            ),
            mock.patch.object(self.runner, "require_runtime_available"),
            mock.patch.object(self.runner, "Mininet", return_value=net),
            mock.patch.object(self.runner, "wait_for_p4runtime"),
            mock.patch.object(
                self.runner,
                "install_pipeline",
                return_value="installed pipeline and verified 9 table entries\n",
            ),
            mock.patch.object(
                self.runner, "CLI", side_effect=RuntimeError("CLI failed")
            ),
            mock.patch.object(
                self.runner, "cleanup_runtime", return_value=cleanup_errors
            ) as cleanup,
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr),
        ):
            with self.assertRaisesRegex(RuntimeError, "CLI failed"):
                self.runner.run_runtime(1)
        cleanup.assert_called_once_with(net)
        self.assertIn("cleanup failed: stop Mininet: cleanup failed", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
