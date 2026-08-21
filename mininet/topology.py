"""Deterministic three-host topology for the P4 firewall."""

import os
import subprocess
from pathlib import Path

from mininet.node import Host, Switch
from mininet.topo import Topo


SWITCH_NAME = "s1"
SWITCH_DPID = "0000000000000001"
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
        "switch_port": 1,
    },
    "h2": {
        "ip": "10.0.2.1/24",
        "mac": "02:00:00:00:02:01",
        "gateway": "10.0.2.254",
        "gateway_mac": "02:aa:00:00:02:fe",
        "switch_port": 2,
    },
    "h3": {
        "ip": "10.0.3.1/24",
        "mac": "02:00:00:00:03:01",
        "gateway": "10.0.3.254",
        "gateway_mac": "02:aa:00:00:03:fe",
        "switch_port": 3,
    },
}


class P4RuntimeSwitch(Switch):
    """Mininet switch backed by one owned simple_switch_grpc process."""

    stop_timeout = 2

    def __init__(
        self,
        name,
        *,
        executable,
        runtime_dir,
        device_id=DEVICE_ID,
        grpc_port=P4RUNTIME_PORT,
        thrift_port=THRIFT_PORT,
        **params,
    ):
        if not isinstance(name, str) or not name or Path(name).name != name:
            raise ValueError(f"invalid switch name: {name!r}")
        self.executable = self._executable_path(executable)
        self.runtime_dir = self._runtime_path(runtime_dir)
        self.device_id = self._integer("device_id", device_id, 1, 2**64 - 1)
        self.grpc_port = self._integer("grpc_port", grpc_port, 1, 65535)
        self.thrift_port = self._integer("thrift_port", thrift_port, 1, 65535)
        if self.grpc_port == self.thrift_port:
            raise ValueError("grpc_port and thrift_port must differ")

        self.notifications_path = self.runtime_dir / f"{name}-notifications.ipc"
        self.log_path = self.runtime_dir / f"{name}.log"
        self._process = None
        self._log = None
        super().__init__(name, **params)

    @staticmethod
    def _executable_path(value):
        try:
            path = Path(value).expanduser().resolve(strict=True)
        except (OSError, TypeError) as error:
            raise ValueError(
                f"invalid simple_switch_grpc executable: {value!r}"
            ) from error
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f"simple_switch_grpc executable is not executable: {path}")
        return path

    @staticmethod
    def _runtime_path(value):
        try:
            path = Path(value).expanduser().resolve(strict=True)
        except (OSError, TypeError) as error:
            raise ValueError(f"invalid runtime directory: {value!r}") from error
        if not path.is_dir():
            raise ValueError(f"runtime directory is not a directory: {path}")
        if not os.access(path, os.W_OK | os.X_OK):
            raise ValueError(f"runtime directory is not writable: {path}")
        return path

    @staticmethod
    def _integer(name, value, minimum, maximum):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{name} must be an integer")
        if not minimum <= value <= maximum:
            raise ValueError(f"{name} must be in [{minimum}, {maximum}]")
        return value

    def _interfaces(self):
        interfaces = []
        for port, interface in self.intfs.items():
            if port == 0:
                continue
            if isinstance(port, bool) or not isinstance(port, int):
                raise ValueError(f"invalid switch port: {port!r}")
            if not 1 <= port < 511:
                raise ValueError(f"switch port must be in [1, 510]: {port}")
            if not interface.name:
                raise ValueError(f"switch port {port} has no interface name")
            interfaces.append((port, interface.name))
        if not interfaces:
            raise RuntimeError(f"{self.name} has no data-plane interfaces")
        interfaces.sort()
        return interfaces

    def start(self, controllers):
        del controllers
        if self._process is not None:
            raise RuntimeError(f"{self.name} is already started")

        command = [
            str(self.executable),
            "--no-p4",
            "--device-id",
            str(self.device_id),
            "--thrift-port",
            str(self.thrift_port),
            "--notifications-addr",
            f"ipc://{self.notifications_path}",
            "--log-console",
            "--log-level",
            "info",
        ]
        for port, interface in self._interfaces():
            command.extend(("-i", f"{port}@{interface}"))
        command.extend(
            ("--", "--grpc-server-addr", f"127.0.0.1:{self.grpc_port}")
        )

        self._log = self.log_path.open("ab", buffering=0)
        try:
            self._process = self.popen(
                command,
                stdout=self._log,
                stderr=subprocess.STDOUT,
            )
        except Exception:
            self._log.close()
            self._log = None
            raise

    def stop(self, deleteIntfs=True):
        process = self._process
        try:
            if process is not None and process.poll() is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=self.stop_timeout)
                except subprocess.TimeoutExpired:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=self.stop_timeout)
            self._process = None
        finally:
            if self._log is not None:
                self._log.close()
                self._log = None
            super().stop(deleteIntfs=deleteIntfs)


class FirewallHost(Host):
    """Host with deterministic routing and neighbor configuration."""

    def config(self, gateway, gateway_mac, **params):
        result = super().config(**params)
        interface = self.defaultIntf()
        self.cmd("ip route replace default via", gateway, "dev", interface)
        self.cmd(
            "ip neigh replace",
            gateway,
            "lladdr",
            gateway_mac,
            "nud permanent dev",
            interface,
        )
        self.cmd(
            "ethtool -K",
            interface,
            "rx off tx off sg off tso off gso off gro off lro off",
        )
        return result


class FirewallTopo(Topo):
    """Two inside hosts and one outside host connected to one switch."""

    def build(self):
        switch = self.addSwitch(SWITCH_NAME, dpid=SWITCH_DPID)
        for name, config in HOST_CONFIG.items():
            host = self.addHost(
                name,
                cls=FirewallHost,
                ip=config["ip"],
                mac=config["mac"],
                gateway=config["gateway"],
                gateway_mac=config["gateway_mac"],
            )
            self.addLink(host, switch, port1=0, port2=config["switch_port"])


topos = {"firewall": FirewallTopo}
