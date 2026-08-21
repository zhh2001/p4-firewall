"""Run the firewall topology with an interactive Mininet CLI."""

import argparse
import math
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from functools import partial
from pathlib import Path

from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.net import Mininet
from topology import (
    DEVICE_ID,
    P4RUNTIME_PORT,
    SWITCH_NAME,
    THRIFT_PORT,
    FirewallTopo,
    P4RuntimeSwitch,
)


ROOT = Path(__file__).resolve().parents[1]
CONTROLLER = ROOT / "build" / "firewall-controller"
P4INFO = ROOT / "build" / "firewall.p4info.txtpb"
BMV2_JSON = ROOT / "build" / "firewall.json"
INTERFACES = (
    "s1-eth1",
    "s1-eth2",
    "s1-eth3",
    "h1-eth0",
    "h2-eth0",
    "h3-eth0",
)


def positive_seconds(value):
    try:
        seconds = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a number") from error
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return seconds


def parse_args(argv):
    parser = argparse.ArgumentParser(description="run the P4 firewall topology")
    parser.add_argument(
        "--readiness-timeout",
        type=positive_seconds,
        default=5.0,
        help="seconds to wait for the P4Runtime endpoint (default: 5)",
    )
    return parser.parse_args(argv)


def runtime_inputs():
    switch_binary = shutil.which("simple_switch_grpc")
    if switch_binary is None:
        raise RuntimeError("simple_switch_grpc is not installed")
    for artifact in (CONTROLLER, P4INFO, BMV2_JSON):
        if not artifact.is_file():
            raise RuntimeError(f"missing build artifact: {artifact}; run make build")
    return switch_binary


def port_is_available(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("0.0.0.0", port))
        except OSError:
            return False
    return True


def interface_exists(interface):
    try:
        socket.if_nametoindex(interface)
    except OSError:
        return False
    return True


def require_runtime_available():
    for port in (P4RUNTIME_PORT, THRIFT_PORT):
        if not port_is_available(port):
            raise RuntimeError(f"required runtime port {port} is unavailable")
    for interface in INTERFACES:
        if interface_exists(interface):
            raise RuntimeError(
                f"required runtime interface already exists: {interface}"
            )


def wait_for_p4runtime(switch, timeout):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        process = switch._process
        if process is None:
            raise RuntimeError("simple_switch_grpc did not start")
        if process.poll() is not None:
            output = switch.log_path.read_text(encoding="utf-8", errors="replace")
            raise RuntimeError(
                f"simple_switch_grpc exited with {process.returncode}:\n{output}"
            )
        try:
            with socket.create_connection(("127.0.0.1", P4RUNTIME_PORT), timeout=0.1):
                return
        except OSError as error:
            last_error = error
            time.sleep(0.05)
    raise RuntimeError(f"P4Runtime endpoint did not become ready: {last_error}")


def install_pipeline():
    command = [
        str(CONTROLLER),
        "-address",
        f"127.0.0.1:{P4RUNTIME_PORT}",
        "-device-id",
        str(DEVICE_ID),
        "-p4info",
        str(P4INFO),
        "-device-config",
        str(BMV2_JSON),
    ]
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("controller timed out") from error

    output = result.stdout + result.stderr
    if result.returncode != 0:
        raise RuntimeError(f"controller failed:\n{output}")
    expected = "installed pipeline and verified 9 table entries\n"
    if result.stdout != expected or result.stderr:
        raise RuntimeError(f"controller returned unexpected output:\n{output}")
    return result.stdout


def stop_process(process, name, errors):
    if process is None:
        return
    try:
        if process.poll() is not None:
            return
        process.terminate()
        process.wait(timeout=1)
    except ProcessLookupError:
        return
    except subprocess.TimeoutExpired:
        try:
            process.kill()
            process.wait(timeout=1)
        except ProcessLookupError:
            return
        except Exception as error:
            errors.append(f"stop {name}: {error}")
    except Exception as error:
        errors.append(f"stop {name}: {error}")


def cleanup_runtime(net):
    if net is None or net.__dict__.get("_firewall_cleanup_started", False):
        return []
    net.__dict__["_firewall_cleanup_started"] = True

    errors = []
    links = list(getattr(net, "links", ()))
    switches = list(getattr(net, "switches", ()))
    hosts = list(getattr(net, "hosts", ()))
    switch_processes = [
        (f"{switch.name} BMv2 process", getattr(switch, "_process", None))
        for switch in switches
    ]
    node_processes = [
        (f"{node.name} shell", getattr(node, "shell", None))
        for node in [*hosts, *switches]
    ]

    try:
        net.stop()
    except Exception as error:
        errors.append(f"stop Mininet: {error}")
        for link in links:
            try:
                link.stop()
            except Exception as fallback_error:
                errors.append(f"stop link: {fallback_error}")
        for switch in switches:
            try:
                switch.stop()
            except Exception as fallback_error:
                errors.append(f"stop {switch.name}: {fallback_error}")
            try:
                switch.terminate()
            except Exception as fallback_error:
                errors.append(f"terminate {switch.name}: {fallback_error}")
        for host in hosts:
            try:
                host.terminate()
            except Exception as fallback_error:
                errors.append(f"terminate {host.name}: {fallback_error}")

    for name, process in [*switch_processes, *node_processes]:
        stop_process(process, name, errors)

    deadline = time.monotonic() + 2
    while True:
        remaining_interfaces = [
            interface for interface in INTERFACES if interface_exists(interface)
        ]
        busy_ports = [
            port
            for port in (P4RUNTIME_PORT, THRIFT_PORT)
            if not port_is_available(port)
        ]
        if not remaining_interfaces and not busy_ports:
            break
        if time.monotonic() >= deadline:
            details = []
            if remaining_interfaces:
                details.append(f"interfaces: {', '.join(remaining_interfaces)}")
            if busy_ports:
                details.append(f"ports: {', '.join(map(str, busy_ports))}")
            errors.append("runtime cleanup incomplete (" + "; ".join(details) + ")")
            break
        time.sleep(0.05)

    return errors


def run_runtime(readiness_timeout):
    if os.geteuid() != 0:
        raise RuntimeError("Mininet runtime requires root")

    switch_binary = runtime_inputs()
    require_runtime_available()
    setLogLevel("info")

    with tempfile.TemporaryDirectory(prefix="p4-firewall-mininet-") as directory:
        switch = partial(
            P4RuntimeSwitch,
            executable=switch_binary,
            runtime_dir=directory,
            device_id=DEVICE_ID,
            grpc_port=P4RUNTIME_PORT,
            thrift_port=THRIFT_PORT,
        )
        net = None
        try:
            net = Mininet(controller=None, switch=switch, build=False)
            net.topo = FirewallTopo()
            net.build()
            net.start()
            wait_for_p4runtime(net[SWITCH_NAME], readiness_timeout)
            sys.stdout.write(install_pipeline())
            CLI(net)
        finally:
            try:
                cleanup_errors = cleanup_runtime(net)
            except Exception as error:
                cleanup_errors = [f"unexpected cleanup error: {error}"]
            if cleanup_errors:
                message = "cleanup failed: " + "; ".join(cleanup_errors)
                if sys.exc_info()[0] is None:
                    raise RuntimeError(message)
                print(message, file=sys.stderr)


def stop_on_signal(signum, _frame):
    raise SystemExit(128 + signum)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    previous_handlers = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        previous_handlers[signum] = signal.signal(signum, stop_on_signal)
    try:
        run_runtime(args.readiness_timeout)
    except KeyboardInterrupt:
        return 130
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 1
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
