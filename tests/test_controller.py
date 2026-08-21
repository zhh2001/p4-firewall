import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CONTROLLER = ROOT / "build" / "firewall-controller"
P4INFO = ROOT / "build" / "firewall.p4info.txtpb"
BMV2_JSON = ROOT / "build" / "firewall.json"
P4RUNTIME_ADDRESS = ("127.0.0.1", 9559)
THRIFT_ADDRESS = ("127.0.0.1", 9090)


class ControllerIntegrationTest(unittest.TestCase):
    def assert_port_available(self, address):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(address)
            except OSError as error:
                self.fail(f"required test port {address[1]} is unavailable: {error}")

    def wait_for_p4runtime(self, process, log_path):
        deadline = time.monotonic() + 5.0
        last_error = None
        while time.monotonic() < deadline:
            if process.poll() is not None:
                output = log_path.read_text(encoding="utf-8", errors="replace")
                self.fail(
                    f"simple_switch_grpc exited with {process.returncode}:\n{output}"
                )
            try:
                with socket.create_connection(P4RUNTIME_ADDRESS, timeout=0.1):
                    return
            except OSError as error:
                last_error = error
                time.sleep(0.05)

        self.fail(f"P4Runtime endpoint did not become ready: {last_error}")

    def run_controller(self, *extra_args):
        command = [
            str(CONTROLLER),
            "-address",
            f"{P4RUNTIME_ADDRESS[0]}:{P4RUNTIME_ADDRESS[1]}",
            "-device-id",
            "1",
            "-p4info",
            str(P4INFO),
            "-device-config",
            str(BMV2_JSON),
            *extra_args,
        ]
        return subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_install_and_verify_readback(self):
        switch_binary = shutil.which("simple_switch_grpc")
        self.assertIsNotNone(switch_binary, "simple_switch_grpc is not installed")
        for artifact in (CONTROLLER, P4INFO, BMV2_JSON):
            self.assertTrue(artifact.is_file(), f"missing build artifact: {artifact}")

        self.assert_port_available(P4RUNTIME_ADDRESS)
        self.assert_port_available(THRIFT_ADDRESS)

        with tempfile.TemporaryDirectory(prefix="p4-firewall-bmv2-") as directory:
            runtime_dir = Path(directory)
            log_path = runtime_dir / "simple-switch.log"
            notification_path = runtime_dir / "notifications.ipc"
            command = [
                switch_binary,
                "--no-p4",
                "--device-id",
                "1",
                "--thrift-port",
                str(THRIFT_ADDRESS[1]),
                "--notifications-addr",
                f"ipc://{notification_path}",
                "--",
                "--grpc-server-addr",
                f"{P4RUNTIME_ADDRESS[0]}:{P4RUNTIME_ADDRESS[1]}",
            ]

            process = None
            with log_path.open("w+b") as switch_log:
                try:
                    process = subprocess.Popen(
                        command,
                        cwd=runtime_dir,
                        stdout=switch_log,
                        stderr=subprocess.STDOUT,
                    )
                    self.wait_for_p4runtime(process, log_path)

                    install = self.run_controller()
                    install_output = install.stdout + install.stderr
                    self.assertEqual(install.returncode, 0, install_output)
                    self.assertIn(
                        "installed pipeline and verified 9 table entries",
                        install_output,
                    )

                    verify = self.run_controller("-verify-only")
                    verify_output = verify.stdout + verify.stderr
                    self.assertEqual(verify.returncode, 0, verify_output)
                    self.assertIn(
                        "verified pipeline and 9 table entries",
                        verify_output,
                    )
                finally:
                    if process is not None and process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
