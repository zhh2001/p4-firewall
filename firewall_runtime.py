"""Run the firewall topology with P4Net and the Go controller."""

import argparse
import os
import signal
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from p4net import Network
from p4net.cli import P4NetShell
from p4net.runtime.exceptions import P4NetError
from p4net.topo import Topology


ROOT = Path(__file__).resolve().parent
CONTROLLER = ROOT / "build" / "firewall-controller"
P4INFO = ROOT / "build" / "firewall.p4info.txtpb"
BMV2_JSON = ROOT / "build" / "firewall.json"

SWITCH_NAME = "s1"
DEVICE_ID = 1
P4RUNTIME_PORT = 9559
THRIFT_PORT = 9090
INSIDE_PORTS = (1, 2)
OUTSIDE_PORTS = (3,)

HOST_CONFIG = {
    "h1": {
        "ip": "10.0.1.1/24",
        "mac": "02:00:00:00:01:01",
        "gateway": "10.0.1.254",
        "gateway_mac": "02:aa:00:00:01:fe",
        "switch_port": INSIDE_PORTS[0],
    },
    "h2": {
        "ip": "10.0.2.1/24",
        "mac": "02:00:00:00:02:01",
        "gateway": "10.0.2.254",
        "gateway_mac": "02:aa:00:00:02:fe",
        "switch_port": INSIDE_PORTS[1],
    },
    "h3": {
        "ip": "10.0.3.1/24",
        "mac": "02:00:00:00:03:01",
        "gateway": "10.0.3.254",
        "gateway_mac": "02:aa:00:00:03:fe",
        "switch_port": OUTSIDE_PORTS[0],
    },
}


def build_topology():
    topology = Topology()
    switch = topology.add_switch(
        SWITCH_NAME,
        device_id=DEVICE_ID,
        grpc_port=P4RUNTIME_PORT,
        thrift_port=THRIFT_PORT,
    )
    for name, config in HOST_CONFIG.items():
        host = topology.add_host(
            name,
            ip=config["ip"],
            mac=config["mac"],
            default_route=config["gateway"],
        )
        topology.add_link(host, switch, port_a=0, port_b=config["switch_port"])
    return topology


def configure_hosts(network):
    for name, config in HOST_CONFIG.items():
        host = network.host(name)
        interface = next(iter(host.interfaces))
        host.exec([
            "ip", "neigh", "replace", config["gateway"],
            "lladdr", config["gateway_mac"], "nud", "permanent", "dev", interface,
        ], timeout=5)
        host.exec([
            "ethtool", "-K", interface, "rx", "off", "tx", "off", "sg", "off",
            "tso", "off", "gso", "off", "gro", "off", "lro", "off",
        ], timeout=5)


def configure_switch(network, *, verify_only=False):
    switch = network.switch(SWITCH_NAME).bmv2
    command = [
        str(CONTROLLER),
        "-address", switch.grpc_address,
        "-device-id", str(switch.device_id),
        "-p4info", str(P4INFO),
        "-device-config", str(BMV2_JSON),
    ]
    expected = "installed pipeline and verified 9 table entries\n"
    if verify_only:
        command.append("-verify-only")
        expected = "verified pipeline and 9 table entries\n"
    try:
        result = subprocess.run(
            command, cwd=ROOT, capture_output=True, text=True, timeout=20,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("controller timed out") from error

    output = result.stdout + result.stderr
    if result.returncode != 0:
        raise RuntimeError(f"controller failed:\n{output}")
    if result.stdout != expected or result.stderr:
        raise RuntimeError(f"controller returned unexpected output:\n{output}")
    return result.stdout


@contextmanager
def running_firewall():
    if os.geteuid() != 0:
        raise RuntimeError("firewall runtime requires root")
    for artifact in (CONTROLLER, P4INFO, BMV2_JSON):
        if not artifact.is_file():
            raise RuntimeError(f"missing build artifact: {artifact}. Run make build.")

    with tempfile.TemporaryDirectory(prefix="p4-firewall-") as directory:
        log_dir = Path(directory)
        network = Network(build_topology(), external_controller=True, log_dir=log_dir)
        try:
            try:
                network.start()
            except P4NetError as error:
                log = log_dir / f"{SWITCH_NAME}.log"
                if log.is_file():
                    output = log.read_text(encoding="utf-8", errors="replace").strip()
                    if output:
                        raise RuntimeError(f"{error}\n{output}") from error
                raise
            configure_hosts(network)
            print(configure_switch(network), end="", flush=True)
            yield network
        finally:
            failure = sys.exc_info()[0]
            try:
                network.stop()
            except Exception as error:
                if failure is None:
                    raise
                print(f"cleanup failed: {error}", file=sys.stderr)


@contextmanager
def termination_signals(*signals, cleanup=None, exit_exception=SystemExit):
    owner_pid = os.getpid()

    def stop_on_signal(signum, _frame):
        # Forked helpers inherit the topology owner's signal handlers.
        if os.getpid() != owner_pid:
            signal.signal(signum, signal.SIG_DFL)
            signal.raise_signal(signum)
            return
        try:
            if cleanup is not None:
                cleanup()
        finally:
            raise exit_exception(128 + signum)

    def install_handlers():
        return {signum: signal.signal(signum, stop_on_signal) for signum in signals}

    handlers = install_handlers()
    try:
        yield install_handlers
    finally:
        for signum, handler in handlers.items():
            signal.signal(signum, handler)


def main(argv=None):
    parser = argparse.ArgumentParser(description="run the P4 firewall with P4Net")
    parser.parse_args(argv)
    try:
        with (
            termination_signals(signal.SIGTERM, signal.SIGHUP),
            running_firewall() as network,
        ):
            print("Firewall ready. Type 'help' for commands or 'exit' to stop.", flush=True)
            P4NetShell(network, history_file=network.log_dir / "history").run()
    except KeyboardInterrupt:
        return 130
    except (OSError, P4NetError, RuntimeError, subprocess.SubprocessError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
