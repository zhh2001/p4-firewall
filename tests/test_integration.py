import base64
import importlib.util
import ipaddress
import os
import select
import signal
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib
from functools import partial
from pathlib import Path

from mininet.log import setLogLevel
from mininet.net import Mininet
from scapy.all import AsyncSniffer, Ether, IP, IPOption_NOP, Raw, TCP, UDP
from scapy.layers.inet import checksum


ROOT = Path(__file__).resolve().parents[1]
TOPOLOGY = ROOT / "mininet" / "topology.py"
CONTROLLER = ROOT / "build" / "firewall-controller"
P4INFO = ROOT / "build" / "firewall.p4info.txtpb"
BMV2_JSON = ROOT / "build" / "firewall.json"

INTERNAL_IP = "10.0.1.101"
INSIDE_PEER_IP = "10.0.2.102"
EXTERNAL_IP = "10.0.3.103"
OBSERVATION_WINDOW = 0.2

PACKET_PATHS = {
    "inside": {
        "source_host": "h1",
        "destination_host": "h3",
        "ingress_interface": "s1-eth1",
        "egress_interface": "s1-eth3",
    },
    "outside": {
        "source_host": "h3",
        "destination_host": "h1",
        "ingress_interface": "s1-eth3",
        "egress_interface": "s1-eth1",
    },
    "inside-to-inside": {
        "source_host": "h1",
        "destination_host": "h2",
        "ingress_interface": "s1-eth1",
        "egress_interface": "s1-eth2",
    },
}

SEND_FRAME = """
import base64
import sys
from scapy.all import Ether, sendp

sendp(Ether(base64.b64decode(sys.argv[1])), iface=sys.argv[2], verbose=False)
"""

TCP_SERVER = """
import base64
import socket
import sys

address = sys.argv[1]
port = int(sys.argv[2])
response = base64.b64decode(sys.argv[3])
expected_size = int(sys.argv[4])

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((address, port))
    listener.listen(1)
    listener.settimeout(5)
    print("READY", flush=True)
    connection, _ = listener.accept()
    with connection:
        connection.settimeout(5)
        request = b""
        while len(request) < expected_size:
            chunk = connection.recv(expected_size - len(request))
            if not chunk:
                break
            request += chunk
        connection.sendall(response)
        try:
            connection.recv(1)
        except ConnectionResetError:
            pass
print(base64.b64encode(request).decode("ascii"), flush=True)
"""

TCP_CLIENT = """
import base64
import socket
import struct
import sys

source_address = sys.argv[1]
source_port = int(sys.argv[2])
destination_address = sys.argv[3]
destination_port = int(sys.argv[4])
request = base64.b64decode(sys.argv[5])
expected_size = int(sys.argv[6])

connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
connection.settimeout(5)
connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
connection.bind((source_address, source_port))
connection.connect((destination_address, destination_port))
connection.sendall(request)
response = b""
while len(response) < expected_size:
    chunk = connection.recv(expected_size - len(response))
    if not chunk:
        break
    response += chunk
connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
connection.close()
print(base64.b64encode(response).decode("ascii"), flush=True)
"""

UDP_SERVER = """
import base64
import socket
import sys

address = sys.argv[1]
port = int(sys.argv[2])
response = base64.b64decode(sys.argv[3])
expected_size = int(sys.argv[4])

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
    listener.bind((address, port))
    listener.settimeout(5)
    print("READY", flush=True)
    request, peer = listener.recvfrom(expected_size)
    listener.sendto(response, peer)
print(base64.b64encode(request).decode("ascii"), flush=True)
"""

UDP_CLIENT = """
import base64
import socket
import sys

source_address = sys.argv[1]
source_port = int(sys.argv[2])
destination_address = sys.argv[3]
destination_port = int(sys.argv[4])
request = base64.b64decode(sys.argv[5])
expected_size = int(sys.argv[6])

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
    connection.settimeout(5)
    connection.bind((source_address, source_port))
    connection.connect((destination_address, destination_port))
    connection.send(request)
    response = connection.recv(expected_size)
print(base64.b64encode(response).decode("ascii"), flush=True)
"""


def load_topology_module():
    spec = importlib.util.spec_from_file_location("firewall_runtime", TOPOLOGY)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {TOPOLOGY}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def port_is_available(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("0.0.0.0", port))
        except OSError:
            return False
    return True


def stop_process(process, name, errors):
    if process is None or process.poll() is not None:
        return
    try:
        process.terminate()
        process.wait(timeout=1)
    except ProcessLookupError:
        return
    except subprocess.TimeoutExpired:
        try:
            process.kill()
            process.wait(timeout=1)
        except (ProcessLookupError, subprocess.TimeoutExpired) as error:
            errors.append(f"stop {name}: {error}")


class FirewallIntegrationTest(unittest.TestCase):
    topology = None
    net = None
    sniffer = None
    runtime = None
    packets = []
    packet_condition = threading.Condition()
    child_processes = []
    cleanup_started = False
    ownership_started = False

    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise unittest.SkipTest("Mininet integration tests require root")

        setLogLevel("warning")
        cls.topology = load_topology_module()
        cls.net = None
        cls.sniffer = None
        cls.runtime = None
        cls.packets = []
        cls.packet_condition = threading.Condition()
        cls.child_processes = []
        cls.cleanup_started = False
        cls.ownership_started = False

        switch_binary = shutil.which("simple_switch_grpc")
        if switch_binary is None:
            raise RuntimeError("simple_switch_grpc is not installed")
        for artifact in (CONTROLLER, P4INFO, BMV2_JSON):
            if not artifact.is_file():
                raise RuntimeError(f"missing build artifact: {artifact}")
        for port in (cls.topology.P4RUNTIME_PORT, cls.topology.THRIFT_PORT):
            if not port_is_available(port):
                raise RuntimeError(f"required test port {port} is unavailable")
        for interface in ("s1-eth1", "s1-eth2", "s1-eth3"):
            try:
                socket.if_nametoindex(interface)
            except OSError:
                continue
            raise RuntimeError(f"required test interface already exists: {interface}")

        cls.ownership_started = True
        cls.addClassCleanup(cls.cleanup_runtime)
        cls.runtime = tempfile.TemporaryDirectory(prefix="p4-firewall-mininet-")
        switch = partial(
            cls.topology.P4RuntimeSwitch,
            executable=switch_binary,
            runtime_dir=cls.runtime.name,
            device_id=cls.topology.DEVICE_ID,
            grpc_port=cls.topology.P4RUNTIME_PORT,
            thrift_port=cls.topology.THRIFT_PORT,
        )
        cls.net = Mininet(controller=None, switch=switch, build=False)
        cls.net.topo = cls.topology.FirewallTopo()
        cls.net.build()
        cls.net.start()
        cls.wait_for_p4runtime()
        cls.install_pipeline()

        ready = threading.Event()
        cls.sniffer = AsyncSniffer(
            iface=["s1-eth1", "s1-eth2", "s1-eth3"],
            store=False,
            prn=cls.record_packet,
            started_callback=ready.set,
        )
        cls.sniffer.start()
        if not ready.wait(timeout=2):
            raise RuntimeError("packet capture did not become ready")

    @classmethod
    def cleanup_runtime(cls):
        if cls.cleanup_started or not cls.ownership_started:
            return
        cls.cleanup_started = True
        errors = []
        sniffer = cls.sniffer
        net = cls.net
        runtime = cls.runtime
        switches = list(net.switches) if net is not None else []
        nodes = list(net.hosts) + switches if net is not None else []
        switch_processes = [(switch.name, switch._process) for switch in switches]
        node_shells = [(node.name, node.shell) for node in nodes]

        if sniffer is not None and sniffer.running:
            try:
                sniffer.stop()
            except Exception as error:
                errors.append(f"stop packet capture: {error}")
        thread = getattr(sniffer, "thread", None)
        if thread is not None and thread.is_alive():
            errors.append("packet capture thread remains after cleanup")

        for index, process in enumerate(cls.child_processes):
            stop_process(process, f"test child {index}", errors)

        if net is not None:
            try:
                net.stop()
            except Exception as error:
                errors.append(f"stop Mininet: {error}")
                for link in net.links:
                    try:
                        link.stop()
                    except Exception:
                        pass
                for switch in switches:
                    try:
                        switch.stop()
                    except Exception:
                        pass
                    try:
                        switch.terminate()
                    except Exception:
                        pass
                for host in net.hosts:
                    try:
                        host.terminate()
                    except Exception:
                        pass

        for name, process in switch_processes:
            stop_process(process, f"{name} BMv2 process", errors)
        for name, process in node_shells:
            stop_process(process, f"{name} shell", errors)

        if runtime is not None:
            try:
                runtime.cleanup()
            except Exception as error:
                errors.append(f"remove runtime directory: {error}")

        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            interfaces_gone = True
            for interface in ("s1-eth1", "s1-eth2", "s1-eth3"):
                try:
                    socket.if_nametoindex(interface)
                    interfaces_gone = False
                except OSError:
                    pass
            ports_free = all(
                port_is_available(port)
                for port in (
                    cls.topology.P4RUNTIME_PORT,
                    cls.topology.THRIFT_PORT,
                )
            )
            if interfaces_gone and ports_free:
                break
            time.sleep(0.05)
        else:
            errors.append("Mininet interfaces or runtime ports remain after cleanup")

        cls.sniffer = None
        cls.net = None
        cls.runtime = None
        cls.ownership_started = False

        if errors:
            raise AssertionError("; ".join(errors))

    @classmethod
    def wait_for_p4runtime(cls):
        deadline = time.monotonic() + 5
        switch = cls.net[cls.topology.SWITCH_NAME]
        last_error = None
        while time.monotonic() < deadline:
            if switch._process is not None and switch._process.poll() is not None:
                output = switch.log_path.read_text(encoding="utf-8", errors="replace")
                raise RuntimeError(
                    f"simple_switch_grpc exited with {switch._process.returncode}:\n{output}"
                )
            try:
                with socket.create_connection(
                    ("127.0.0.1", cls.topology.P4RUNTIME_PORT), timeout=0.1
                ):
                    return
            except OSError as error:
                last_error = error
                time.sleep(0.05)
        raise RuntimeError(f"P4Runtime endpoint did not become ready: {last_error}")

    @classmethod
    def install_pipeline(cls):
        command = [
            str(CONTROLLER),
            "-address",
            f"127.0.0.1:{cls.topology.P4RUNTIME_PORT}",
            "-device-id",
            str(cls.topology.DEVICE_ID),
            "-p4info",
            str(P4INFO),
            "-device-config",
            str(BMV2_JSON),
        ]
        result = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        output = result.stdout + result.stderr
        if result.returncode != 0:
            raise RuntimeError(f"controller failed:\n{output}")
        if "installed pipeline and verified 9 table entries" not in output:
            raise RuntimeError(f"controller did not verify configuration:\n{output}")

        verify = subprocess.run(
            [*command, "-verify-only"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if verify.returncode != 0:
            raise RuntimeError(
                f"controller verification failed:\n{verify.stdout}{verify.stderr}"
            )
        if verify.stdout != "verified pipeline and 9 table entries\n" or verify.stderr:
            raise RuntimeError(
                "controller verification returned unexpected output:\n"
                f"{verify.stdout}{verify.stderr}"
            )

    @classmethod
    def record_packet(cls, packet):
        with cls.packet_condition:
            cls.packets.append(packet)
            cls.packet_condition.notify_all()

    def setUp(self):
        with self.packet_condition:
            self.packets.clear()
        self.packet_id = 1000

    @staticmethod
    def packet_path(direction):
        try:
            return PACKET_PATHS[direction]
        except KeyError as error:
            raise ValueError(f"invalid direction: {direction}") from error

    def packet(
        self,
        direction,
        internal_port=None,
        external_port=None,
        flags=None,
        *,
        payload=b"",
        internal_ip=INTERNAL_IP,
        inside_peer_ip=INSIDE_PEER_IP,
        external_ip=EXTERNAL_IP,
        transport=TCP,
        ip_protocol=None,
    ):
        packet_id = self.packet_id
        self.packet_id += 1
        path = self.packet_path(direction)
        source = self.topology.HOST_CONFIG[path["source_host"]]
        ethernet = Ether(src=source["mac"], dst=source["gateway_mac"])
        if direction == "inside":
            source_ip = internal_ip
            destination_ip = external_ip
            source_port = internal_port
            destination_port = external_port
        elif direction == "outside":
            source_ip = external_ip
            destination_ip = internal_ip
            source_port = external_port
            destination_port = internal_port
        else:
            source_ip = internal_ip
            destination_ip = inside_peer_ip
            source_port = internal_port
            destination_port = external_port

        if transport is TCP:
            if flags is None:
                raise ValueError("TCP flags are required")
            header = TCP(sport=source_port, dport=destination_port, flags=flags)
            protocol = socket.IPPROTO_TCP
        elif transport is UDP:
            if flags is not None:
                raise ValueError("UDP packets do not have TCP flags")
            header = UDP(sport=source_port, dport=destination_port)
            protocol = socket.IPPROTO_UDP
        elif transport is None:
            if flags is not None:
                raise ValueError("packets without TCP cannot have TCP flags")
            if ip_protocol is None:
                raise ValueError("IPv4 protocol is required without a transport header")
            header = None
            protocol = ip_protocol
        else:
            raise ValueError(f"unsupported transport: {transport}")

        if ip_protocol is not None and ip_protocol != protocol:
            raise ValueError("IPv4 protocol does not match the transport header")
        ipv4 = IP(
            src=source_ip,
            dst=destination_ip,
            ttl=64,
            id=packet_id,
            proto=protocol,
        )
        frame = ethernet / ipv4
        if header is not None:
            frame /= header
        if payload:
            frame /= Raw(payload)
        return Ether(bytes(frame))

    @staticmethod
    def transport_layer(frame):
        if frame.haslayer(TCP):
            return TCP
        if frame.haslayer(UDP):
            return UDP
        raise ValueError("frame has no supported transport header")

    @staticmethod
    def protocol_name(frame):
        if frame.haslayer(TCP):
            return "TCP"
        if frame.haslayer(UDP):
            return "UDP"
        return f"IPv4 protocol {frame[IP].proto}"

    def udp_packet(self, direction, internal_port, external_port, **params):
        return self.packet(
            direction,
            internal_port,
            external_port,
            transport=UDP,
            **params,
        )

    @staticmethod
    def with_ipv4_fields(frame, **fields):
        for name, value in fields.items():
            setattr(frame[IP], name, value)
        frame[IP].chksum = None
        return Ether(bytes(frame))

    def send(self, direction, frame):
        path = self.packet_path(direction)
        host = self.net[path["source_host"]]
        encoded = base64.b64encode(bytes(frame)).decode("ascii")
        process = host.popen(
            [sys.executable, "-c", SEND_FRAME, encoded, host.defaultIntf().name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.child_processes.append(process)
        try:
            stdout, stderr = process.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=2)
            self.fail(f"{direction} packet sender timed out: {stdout}{stderr}")
        self.assertEqual(
            process.returncode,
            0,
            f"{direction} packet sender failed: {stdout}{stderr}",
        )

    def forwarded_copies(self, direction, frame):
        path = self.packet_path(direction)
        config = self.topology.HOST_CONFIG[path["destination_host"]]
        interface = path["egress_interface"]
        packet_id = frame[IP].id
        return [
            packet
            for packet in self.packets
            if packet.sniffed_on == interface
            and packet.haslayer(Ether)
            and packet.haslayer(IP)
            and packet[Ether].dst.lower() == config["mac"]
            and packet[IP].id == packet_id
            and packet[IP].src == frame[IP].src
            and packet[IP].dst == frame[IP].dst
        ]

    def egress_copies(self, direction, frame):
        copies = [
            packet
            for packet in self.packets
            if packet.haslayer(Ether)
            and packet.haslayer(IP)
            and packet[IP].id == frame[IP].id
            and packet[IP].src == frame[IP].src
            and packet[IP].dst == frame[IP].dst
        ]
        ingress = self.ingress_copies(direction, frame)
        if not ingress:
            return copies
        return [packet for packet in copies if packet is not ingress[0]]

    def ingress_copies(self, direction, frame):
        path = self.packet_path(direction)
        config = self.topology.HOST_CONFIG[path["source_host"]]
        interface = path["ingress_interface"]
        return [
            packet
            for packet in self.packets
            if packet.sniffed_on == interface
            and packet.haslayer(Ether)
            and packet.haslayer(IP)
            and packet[Ether].dst.lower() == config["gateway_mac"]
            and packet[IP].id == frame[IP].id
            and packet[IP].src == frame[IP].src
            and packet[IP].dst == frame[IP].dst
        ]

    def wait_for_ingress(self, direction, frame, policy):
        deadline = time.monotonic() + 1
        with self.packet_condition:
            while not self.ingress_copies(direction, frame):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.packet_condition.wait(timeout=remaining)

        copies = self.ingress_copies(direction, frame)
        protocol = self.protocol_name(frame)
        self.assertEqual(
            len(copies),
            1,
            f"{direction} {protocol} {policy}: expected one ingress packet, got {len(copies)}",
        )

    def assert_forwarded(self, direction, frame, policy):
        self.send(direction, frame)
        self.wait_for_ingress(direction, frame, policy)
        deadline = time.monotonic() + 1
        with self.packet_condition:
            while not self.forwarded_copies(direction, frame):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.packet_condition.wait(timeout=remaining)
            quiet_deadline = time.monotonic() + OBSERVATION_WINDOW
            while len(self.egress_copies(direction, frame)) <= 1:
                remaining = quiet_deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.packet_condition.wait(timeout=remaining)

        copies = self.forwarded_copies(direction, frame)
        egress_copies = self.egress_copies(direction, frame)
        transport = self.transport_layer(frame)
        protocol = self.protocol_name(frame)
        self.assertEqual(
            len(egress_copies),
            1,
            f"{direction} {protocol} {policy}: expected one total egress packet, got {len(egress_copies)}",
        )
        self.assertEqual(
            len(copies),
            1,
            f"{direction} {protocol} {policy}: expected one forwarded packet, got {len(copies)}",
        )

        packet = copies[0]
        path = self.packet_path(direction)
        destination = self.topology.HOST_CONFIG[path["destination_host"]]
        self.assertEqual(packet.sniffed_on, path["egress_interface"])
        self.assertEqual(packet[Ether].src.lower(), destination["gateway_mac"])
        self.assertEqual(packet[Ether].dst.lower(), destination["mac"])
        self.assertEqual(packet[IP].src, frame[IP].src)
        self.assertEqual(packet[IP].dst, frame[IP].dst)
        self.assertEqual(packet[IP].ttl, frame[IP].ttl - 1)
        header_length = packet[IP].ihl * 4
        self.assertEqual(checksum(bytes(packet[IP])[:header_length]), 0)
        self.assertEqual(packet[transport].sport, frame[transport].sport)
        self.assertEqual(packet[transport].dport, frame[transport].dport)
        if transport is TCP:
            self.assertEqual(int(packet[TCP].flags), int(frame[TCP].flags))
        else:
            self.assertEqual(packet[UDP].len, frame[UDP].len)
            self.assertEqual(packet[UDP].chksum, frame[UDP].chksum)
        self.assertEqual(
            bytes(packet[transport].payload), bytes(frame[transport].payload)
        )

    def assert_dropped(self, direction, frame, policy):
        self.send(direction, frame)
        self.wait_for_ingress(direction, frame, policy)
        deadline = time.monotonic() + OBSERVATION_WINDOW
        with self.packet_condition:
            while not self.egress_copies(direction, frame):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.packet_condition.wait(timeout=remaining)
        copies = self.egress_copies(direction, frame)
        protocol = self.protocol_name(frame)
        self.assertEqual(
            copies,
            [],
            f"{direction} {protocol} {policy}: expected drop, observed {len(copies)} forwarded packet(s)",
        )

    def ethernet_payload_copies(self, interface, ether_type, payload):
        return [
            packet
            for packet in self.packets
            if packet.sniffed_on == interface
            and packet.haslayer(Ether)
            and packet[Ether].type == ether_type
            and payload in bytes(packet[Ether].payload)
        ]

    def assert_non_ipv4_dropped(self, frame, payload):
        self.send("inside", frame)
        deadline = time.monotonic() + 1
        with self.packet_condition:
            while not self.ethernet_payload_copies(
                "s1-eth1", frame[Ether].type, payload
            ):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.packet_condition.wait(timeout=remaining)

            quiet_deadline = time.monotonic() + OBSERVATION_WINDOW
            while not any(
                self.ethernet_payload_copies(interface, frame[Ether].type, payload)
                for interface in ("s1-eth2", "s1-eth3")
            ):
                remaining = quiet_deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.packet_condition.wait(timeout=remaining)

        ingress = self.ethernet_payload_copies("s1-eth1", frame[Ether].type, payload)
        forwarded = [
            packet
            for interface in ("s1-eth2", "s1-eth3")
            for packet in self.ethernet_payload_copies(
                interface, frame[Ether].type, payload
            )
        ]
        self.assertEqual(
            len(ingress),
            1,
            f"non-IPv4 Ethernet: expected one ingress frame, got {len(ingress)}",
        )
        self.assertEqual(
            forwarded,
            [],
            "non-IPv4 Ethernet: expected drop, observed forwarded frame",
        )

    def establish(
        self,
        internal_port,
        external_port,
        *,
        internal_ip=INTERNAL_IP,
        external_ip=EXTERNAL_IP,
    ):
        self.assert_forwarded(
            "inside",
            self.packet(
                "inside",
                internal_port,
                external_port,
                "S",
                internal_ip=internal_ip,
                external_ip=external_ip,
            ),
            "allowed initial SYN",
        )
        self.assert_forwarded(
            "outside",
            self.packet(
                "outside",
                internal_port,
                external_port,
                "SA",
                internal_ip=internal_ip,
                external_ip=external_ip,
            ),
            "matching SYN+ACK",
        )
        self.assert_forwarded(
            "inside",
            self.packet(
                "inside",
                internal_port,
                external_port,
                "A",
                internal_ip=internal_ip,
                external_ip=external_ip,
            ),
            "final handshake ACK",
        )

    @staticmethod
    def flow_index(
        internal_ip,
        external_ip,
        internal_port,
        external_port,
        protocol=socket.IPPROTO_TCP,
    ):
        key = (
            ipaddress.IPv4Address(internal_ip).packed
            + ipaddress.IPv4Address(external_ip).packed
            + struct.pack("!HHB", internal_port, external_port, protocol)
        )
        return zlib.crc32(key) % 1024

    def process_output(self, process, name, timeout=6):
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            errors = []
            stop_process(process, name, errors)
            self.fail(
                f"{name} timed out" + (f": {'; '.join(errors)}" if errors else "")
            )
        self.assertEqual(
            process.returncode,
            0,
            f"{name} failed: {stdout}{stderr}",
        )
        return stdout

    def socket_payload_copies(
        self,
        transport,
        interface,
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        payload,
    ):
        return [
            packet
            for packet in self.packets
            if packet.sniffed_on == interface
            and packet.haslayer(Ether)
            and packet.haslayer(IP)
            and packet.haslayer(transport)
            and packet[IP].src == source_ip
            and packet[IP].dst == destination_ip
            and packet[transport].sport == source_port
            and packet[transport].dport == destination_port
            and bytes(packet[transport].payload) == payload
        ]

    def assert_socket_payload(
        self,
        transport,
        direction,
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        payload,
    ):
        ingress_interface = "s1-eth1" if direction == "inside" else "s1-eth3"
        egress_interface = "s1-eth3" if direction == "inside" else "s1-eth1"
        ingress = self.socket_payload_copies(
            transport,
            ingress_interface,
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            payload,
        )
        egress = self.socket_payload_copies(
            transport,
            egress_interface,
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            payload,
        )
        protocol = transport.__name__
        self.assertEqual(
            len(ingress),
            1,
            f"{direction} {protocol} socket payload: expected one ingress packet, got {len(ingress)}",
        )
        self.assertEqual(
            len(egress),
            1,
            f"{direction} {protocol} socket payload: expected one forwarded packet, got {len(egress)}",
        )

        source = self.topology.HOST_CONFIG["h1" if direction == "inside" else "h3"]
        destination = self.topology.HOST_CONFIG["h3" if direction == "inside" else "h1"]
        self.assertEqual(ingress[0][Ether].src.lower(), source["mac"])
        self.assertEqual(ingress[0][Ether].dst.lower(), source["gateway_mac"])
        self.assertEqual(egress[0][Ether].src.lower(), destination["gateway_mac"])
        self.assertEqual(egress[0][Ether].dst.lower(), destination["mac"])
        self.assertEqual(egress[0][IP].ttl, ingress[0][IP].ttl - 1)
        header_length = egress[0][IP].ihl * 4
        self.assertEqual(checksum(bytes(egress[0][IP])[:header_length]), 0)
        if transport is UDP:
            self.assertEqual(egress[0][UDP].len, ingress[0][UDP].len)
            self.assertEqual(egress[0][UDP].chksum, ingress[0][UDP].chksum)

    def socket_exchange(
        self,
        transport,
        server_script,
        client_script,
        source_port,
        destination_port,
        request,
        response,
    ):
        protocol = transport.__name__
        inside_ip = self.topology.HOST_CONFIG["h1"]["ip"].split("/", 1)[0]
        outside_ip = self.topology.HOST_CONFIG["h3"]["ip"].split("/", 1)[0]
        server = self.net["h3"].popen(
            [
                sys.executable,
                "-c",
                server_script,
                outside_ip,
                str(destination_port),
                base64.b64encode(response).decode("ascii"),
                str(len(request)),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.child_processes.append(server)
        client = None
        cleanup_errors = []
        try:
            readable, _, _ = select.select([server.stdout], [], [], 2)
            if not readable:
                self.fail(f"outside {protocol} server did not become ready")
            ready = server.stdout.readline().strip()
            if ready != "READY":
                output = self.process_output(server, f"outside {protocol} server")
                self.fail(
                    f"outside {protocol} server did not become ready: {ready}{output}"
                )

            client = self.net["h1"].popen(
                [
                    sys.executable,
                    "-c",
                    client_script,
                    inside_ip,
                    str(source_port),
                    outside_ip,
                    str(destination_port),
                    base64.b64encode(request).decode("ascii"),
                    str(len(response)),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.child_processes.append(client)
            client_output = self.process_output(client, f"inside {protocol} client")
            server_output = self.process_output(server, f"outside {protocol} server")
        finally:
            stop_process(client, f"inside {protocol} client", cleanup_errors)
            stop_process(server, f"outside {protocol} server", cleanup_errors)
        self.assertEqual(cleanup_errors, [])
        self.assertEqual(
            base64.b64decode(client_output.strip()),
            response,
            f"inside {protocol} client did not receive the response payload",
        )
        self.assertEqual(
            base64.b64decode(server_output.strip()),
            request,
            f"outside {protocol} server did not receive the request payload",
        )

        deadline = time.monotonic() + 1
        with self.packet_condition:
            while not (
                self.socket_payload_copies(
                    transport,
                    "s1-eth3",
                    inside_ip,
                    outside_ip,
                    source_port,
                    destination_port,
                    request,
                )
                and self.socket_payload_copies(
                    transport,
                    "s1-eth1",
                    outside_ip,
                    inside_ip,
                    destination_port,
                    source_port,
                    response,
                )
            ):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.packet_condition.wait(timeout=remaining)
            quiet_deadline = time.monotonic() + OBSERVATION_WINDOW
            while time.monotonic() < quiet_deadline:
                self.packet_condition.wait(timeout=quiet_deadline - time.monotonic())

        self.assert_socket_payload(
            transport,
            "inside",
            inside_ip,
            outside_ip,
            source_port,
            destination_port,
            request,
        )
        self.assert_socket_payload(
            transport,
            "outside",
            outside_ip,
            inside_ip,
            destination_port,
            source_port,
            response,
        )

    def test_inside_to_inside_and_acl_boundaries(self):
        self.assert_forwarded(
            "inside-to-inside",
            self.packet(
                "inside-to-inside",
                44000,
                8081,
                "S",
                payload=b"inside-to-inside-token",
            ),
            "default inside-zone forwarding",
        )

        source_near_miss = "10.0.2.101"
        self.assert_forwarded(
            "inside",
            self.packet(
                "inside",
                44010,
                8081,
                "S",
                internal_ip=source_near_miss,
            ),
            "explicit deny source-prefix near miss",
        )
        self.assert_forwarded(
            "inside",
            self.packet(
                "inside",
                44010,
                8081,
                "R",
                internal_ip=source_near_miss,
            ),
            "source-prefix probe cleanup RST",
        )

    def test_ipv4_fail_closed_validation(self):
        bad_checksum = self.udp_packet(
            "inside", 45000, 9000, payload=b"bad-checksum-token"
        )
        bad_checksum[IP].chksum ^= 1
        bad_checksum = Ether(bytes(bad_checksum))

        tcp_data_offset = self.packet("inside", 45001, 80, "S")
        tcp_data_offset[TCP].dataofs = 4
        tcp_data_offset = Ether(bytes(tcp_data_offset))

        tcp_reserved = self.packet("inside", 45002, 80, "S")
        tcp_reserved[TCP].reserved = 1
        tcp_reserved = Ether(bytes(tcp_reserved))

        udp_short = self.udp_packet("inside", 45003, 9000)
        udp_short[UDP].len = 7
        udp_short = Ether(bytes(udp_short))

        udp_mismatch = self.udp_packet("inside", 45004, 9000)
        udp_mismatch[UDP].len = 9
        udp_mismatch = Ether(bytes(udp_mismatch))

        non_first_fragment = self.packet(
            "inside",
            transport=None,
            ip_protocol=socket.IPPROTO_UDP,
            payload=b"fragment",
        )
        non_first_fragment = self.with_ipv4_fields(non_first_fragment, frag=1)

        cases = (
            (bad_checksum, "invalid IPv4 checksum"),
            (
                self.with_ipv4_fields(self.udp_packet("inside", 45005, 9000), ttl=1),
                "TTL exhaustion",
            ),
            (
                self.with_ipv4_fields(
                    self.udp_packet("inside", 45006, 9000), version=5
                ),
                "unsupported IPv4 version",
            ),
            (
                self.with_ipv4_fields(
                    self.udp_packet("inside", 45007, 9000),
                    options=[IPOption_NOP()],
                    ihl=None,
                    len=None,
                ),
                "IPv4 options",
            ),
            (
                self.with_ipv4_fields(
                    self.udp_packet("inside", 45008, 9000), flags="MF", frag=0
                ),
                "first fragment with MF set",
            ),
            (non_first_fragment, "non-first fragment offset"),
            (
                self.with_ipv4_fields(self.udp_packet("inside", 45009, 9000), len=19),
                "IPv4 total length below header size",
            ),
            (
                self.with_ipv4_fields(self.udp_packet("inside", 45010, 9000), len=200),
                "IPv4 total length exceeds packet size",
            ),
            (tcp_data_offset, "TCP data offset below five words"),
            (tcp_reserved, "nonzero TCP reserved bits"),
            (udp_short, "UDP length below header size"),
            (udp_mismatch, "UDP length does not match IPv4 payload"),
            (
                self.packet(
                    "inside",
                    transport=None,
                    ip_protocol=253,
                    payload=b"unsupported-protocol-token",
                ),
                "unsupported IPv4 protocol",
            ),
            (
                self.udp_packet(
                    "inside",
                    45011,
                    9000,
                    external_ip="192.0.2.1",
                    payload=b"route-miss-token",
                ),
                "IPv4 route miss",
            ),
        )
        for frame, policy in cases:
            with self.subTest(policy=policy):
                self.assert_dropped("inside", frame, policy)

    def test_non_ipv4_is_dropped(self):
        source = self.topology.HOST_CONFIG["h1"]
        payload = b"unsupported-ethernet-token"
        frame = Ether(
            src=source["mac"],
            dst=source["gateway_mac"],
            type=0x88B5,
        ) / Raw(payload)
        self.assert_non_ipv4_dropped(Ether(bytes(frame)), payload)

    def test_real_tcp_socket_exchange(self):
        self.socket_exchange(
            TCP,
            TCP_SERVER,
            TCP_CLIENT,
            32000,
            18080,
            b"tcp-socket-request-token",
            b"tcp-socket-response-token",
        )

    def test_real_udp_socket_exchange(self):
        self.socket_exchange(
            UDP,
            UDP_SERVER,
            UDP_CLIENT,
            33000,
            9000,
            b"udp-socket-request-token",
            b"udp-socket-response-token",
        )

    def test_tcp_state_machine_and_collision_safety(self):
        for flags, internal_port in (("S", 40001), ("A", 40002), ("SA", 40003)):
            self.assert_dropped(
                "outside",
                self.packet("outside", internal_port, 80, flags),
                f"unsolicited {flags}",
            )

        for flags, internal_port in (
            ("A", 40101),
            ("SA", 40102),
            ("FA", 40103),
            ("R", 40104),
        ):
            self.assert_dropped(
                "inside",
                self.packet("inside", internal_port, 80, flags),
                f"invalid opener {flags}",
            )

        self.assert_dropped(
            "inside",
            self.packet("inside", 40200, 8081, "S"),
            "explicit ACL deny before state creation",
        )
        self.assert_dropped(
            "outside",
            self.packet("outside", 40200, 8081, "SA"),
            "return traffic after denied opener",
        )

        self.assert_forwarded(
            "inside",
            self.packet("inside", 30900, 80, "S"),
            "state-machine transition probe SYN",
        )
        self.assert_dropped(
            "outside",
            self.packet("outside", 30900, 80, "A"),
            "ACK is invalid while waiting for SYN+ACK",
        )
        self.assert_forwarded(
            "outside",
            self.packet("outside", 30900, 80, "SA"),
            "valid SYN+ACK after rejected transition",
        )
        self.assert_dropped(
            "inside",
            self.packet("inside", 30900, 80, "S"),
            "SYN is invalid while waiting for final ACK",
        )
        self.assert_forwarded(
            "inside",
            self.packet("inside", 30900, 80, "A"),
            "valid ACK after rejected transition",
        )
        self.assert_forwarded(
            "inside",
            self.packet("inside", 30900, 80, "R"),
            "transition probe cleanup RST",
        )

        self.establish(31000, 80)
        self.assert_forwarded(
            "inside",
            self.packet("inside", 31000, 80, "PA", payload=b"tcp-request-token"),
            "established request payload",
        )
        self.assert_forwarded(
            "outside",
            self.packet("outside", 31000, 80, "PA", payload=b"tcp-response-token"),
            "established response payload",
        )
        self.assert_dropped(
            "outside",
            self.packet("outside", 31000, 81, "A"),
            "wrong external source port",
        )
        self.assert_dropped(
            "outside",
            self.packet("outside", 31001, 80, "A"),
            "wrong internal destination port",
        )
        self.assert_dropped(
            "outside",
            self.packet("outside", 31000, 80, "A", external_ip="10.0.3.104"),
            "wrong external source address",
        )
        self.assert_forwarded(
            "outside",
            self.packet("outside", 31000, 80, "A"),
            "valid tuple after wrong-tuple probes",
        )
        self.assert_forwarded(
            "outside",
            self.packet("outside", 31000, 80, "RA"),
            "matching RST invalidates state",
        )
        self.assert_dropped(
            "outside",
            self.packet("outside", 31000, 80, "A"),
            "reverse ACK after RST",
        )

        self.establish(31010, 80)
        self.assert_dropped(
            "inside",
            self.packet("inside", 31010, 80, "F"),
            "bare FIN is unsupported",
        )
        self.assert_forwarded(
            "outside",
            self.packet("outside", 31010, 80, "A"),
            "state survives rejected bare FIN",
        )
        self.assert_forwarded(
            "inside",
            self.packet("inside", 31010, 80, "FA"),
            "FIN+ACK forwards and invalidates state",
        )
        self.assert_dropped(
            "outside",
            self.packet("outside", 31010, 80, "A"),
            "reverse ACK after FIN+ACK",
        )

        self.establish(31020, 80)
        self.assert_forwarded(
            "outside",
            self.packet("outside", 31020, 80, "A"),
            "reverse traffic before timeout",
        )
        time.sleep(3.25)
        self.assert_dropped(
            "outside",
            self.packet("outside", 31020, 80, "A"),
            "reverse traffic after established timeout",
        )

        collision_a = 20238
        collision_b = 20992
        index_a = self.flow_index(INTERNAL_IP, EXTERNAL_IP, collision_a, 443)
        index_b = self.flow_index(INTERNAL_IP, EXTERNAL_IP, collision_b, 443)
        self.assertEqual(index_a, index_b)
        self.assertNotEqual(collision_a, collision_b)

        self.assert_forwarded(
            "inside",
            self.packet("inside", collision_a, 443, "S"),
            f"collision flow A creates slot {index_a}",
        )
        time.sleep(2.25)
        self.assert_dropped(
            "inside",
            self.packet("inside", collision_b, 443, "S"),
            "colliding flow B cannot replace expired flow A",
        )
        self.assert_dropped(
            "outside",
            self.packet("outside", collision_a, 443, "SA"),
            "late SYN+ACK cannot revive expired flow A",
        )
        self.assert_forwarded(
            "inside",
            self.packet("inside", collision_a, 443, "S"),
            "flow A recreates its expired state",
        )
        self.assert_dropped(
            "outside",
            self.packet("outside", collision_b, 443, "SA"),
            f"collision flow B cannot inherit slot {index_b}",
        )
        self.assert_forwarded(
            "outside",
            self.packet("outside", collision_a, 443, "SA"),
            "collision probe leaves flow A intact",
        )
        self.assert_forwarded(
            "inside",
            self.packet("inside", collision_a, 443, "A"),
            "collision flow A establishes",
        )
        self.assert_forwarded(
            "outside",
            self.packet("outside", collision_a, 443, "A"),
            "collision flow A admits matching return traffic",
        )

    def test_udp_pseudo_sessions_and_collision_safety(self):
        self.assert_dropped(
            "outside",
            self.udp_packet("outside", 43000, 9000, payload=b"unsolicited-udp-token"),
            "unsolicited reverse datagram",
        )

        self.assert_dropped(
            "inside",
            self.udp_packet("inside", 43001, 9001, payload=b"udp-acl-miss-token"),
            "ACL miss for destination port 9001",
        )
        self.assert_dropped(
            "outside",
            self.udp_packet("outside", 43001, 9001, payload=b"udp-no-state-token"),
            "return traffic after ACL miss",
        )
        self.establish(43002, 9001)
        self.assert_forwarded(
            "inside",
            self.packet("inside", 43002, 9001, "R"),
            "TCP protocol rule permits the same destination port",
        )

        tcp_port = 22000
        udp_port = 39874
        tcp_index = self.flow_index(INTERNAL_IP, EXTERNAL_IP, tcp_port, 443)
        udp_index = self.flow_index(
            INTERNAL_IP,
            EXTERNAL_IP,
            udp_port,
            9000,
            socket.IPPROTO_UDP,
        )
        self.assertEqual(tcp_index, udp_index)
        self.establish(tcp_port, 443)
        self.assert_dropped(
            "outside",
            self.udp_packet(
                "outside", udp_port, 9000, payload=b"cross-protocol-collision"
            ),
            f"UDP cannot inherit colliding TCP slot {udp_index}",
        )
        self.assert_forwarded(
            "outside",
            self.packet("outside", tcp_port, 443, "A"),
            "cross-protocol collision leaves TCP state intact",
        )
        self.assert_forwarded(
            "inside",
            self.packet("inside", tcp_port, 443, "R"),
            "cross-protocol collision probe cleanup RST",
        )

        internal_port = 42010
        external_port = 9000
        self.assert_forwarded(
            "inside",
            self.udp_packet(
                "inside",
                internal_port,
                external_port,
                payload=b"udp-request-token",
            ),
            "allowed request creates pseudo-session",
        )
        self.assert_forwarded(
            "outside",
            self.udp_packet(
                "outside",
                internal_port,
                external_port,
                payload=b"udp-response-token",
            ),
            "matching immediate response",
        )
        wrong_tuple_probes = (
            (
                self.udp_packet(
                    "outside",
                    internal_port,
                    external_port + 1,
                    payload=b"udp-wrong-source-port",
                ),
                "wrong external source port",
            ),
            (
                self.udp_packet(
                    "outside",
                    internal_port + 1,
                    external_port,
                    payload=b"udp-wrong-destination-port",
                ),
                "wrong internal destination port",
            ),
            (
                self.udp_packet(
                    "outside",
                    internal_port,
                    external_port,
                    external_ip="10.0.3.104",
                    payload=b"udp-wrong-source-address",
                ),
                "wrong external source address",
            ),
        )
        for probe_number, (probe, policy) in enumerate(wrong_tuple_probes, 1):
            self.assert_dropped("outside", probe, policy)
            self.assert_forwarded(
                "outside",
                self.udp_packet(
                    "outside",
                    internal_port,
                    external_port,
                    payload=f"udp-state-intact-{probe_number}".encode(),
                ),
                f"valid tuple remains after {policy}",
            )

        time.sleep(1.25)
        self.assert_forwarded(
            "inside",
            self.udp_packet(
                "inside",
                internal_port,
                external_port,
                payload=b"udp-refresh-token",
            ),
            "outbound datagram refreshes pseudo-session",
        )
        time.sleep(1.0)
        self.assert_forwarded(
            "outside",
            self.udp_packet(
                "outside",
                internal_port,
                external_port,
                payload=b"udp-after-refresh-token",
            ),
            "response survives beyond the original timeout",
        )
        time.sleep(2.25)
        self.assert_dropped(
            "outside",
            self.udp_packet(
                "outside",
                internal_port,
                external_port,
                payload=b"udp-expired-token",
            ),
            "response after pseudo-session timeout",
        )
        self.assert_forwarded(
            "inside",
            self.udp_packet(
                "inside",
                internal_port,
                external_port,
                payload=b"udp-recreate-token",
            ),
            "outbound datagram recreates expired pseudo-session",
        )

        collision_a = 20238
        collision_b = 20992
        index_a = self.flow_index(
            INTERNAL_IP,
            EXTERNAL_IP,
            collision_a,
            9000,
            socket.IPPROTO_UDP,
        )
        index_b = self.flow_index(
            INTERNAL_IP,
            EXTERNAL_IP,
            collision_b,
            9000,
            socket.IPPROTO_UDP,
        )
        self.assertEqual(index_a, index_b)
        self.assertNotEqual(collision_a, collision_b)
        self.assert_forwarded(
            "inside",
            self.udp_packet(
                "inside", collision_a, 9000, payload=b"udp-collision-a-request"
            ),
            f"UDP collision flow A creates slot {index_a}",
        )
        self.assert_dropped(
            "outside",
            self.udp_packet(
                "outside", collision_b, 9000, payload=b"udp-collision-b-response"
            ),
            f"UDP collision flow B cannot inherit slot {index_b}",
        )
        self.assert_forwarded(
            "outside",
            self.udp_packet(
                "outside", collision_a, 9000, payload=b"udp-collision-a-response"
            ),
            "UDP collision probe leaves flow A intact",
        )


def stop_on_signal(signum, _frame):
    try:
        FirewallIntegrationTest.cleanup_runtime()
    finally:
        raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, stop_on_signal)
    signal.signal(signal.SIGTERM, stop_on_signal)
    unittest.main()
