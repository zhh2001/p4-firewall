import base64
import ipaddress
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest
import zlib
from contextlib import ExitStack

from scapy.all import AsyncSniffer, Ether, IP, IPOption_NOP, Raw, TCP, UDP
from scapy.layers.inet import checksum

from firewall_runtime import (
    HOST_CONFIG,
    P4RUNTIME_PORT,
    SWITCH_NAME,
    THRIFT_PORT,
    configure_switch,
    running_firewall,
    termination_signals,
)


INTERNAL_IP = "10.0.1.101"
INSIDE_PEER_IP = "10.0.2.102"
EXTERNAL_IP = "10.0.3.103"
OBSERVATION_WINDOW = 0.2
UDP_SESSION_TIMEOUT = 2.0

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
import socket
import sys

with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
    sender.bind((sys.argv[1], 0))
    for frame in sys.argv[2:]:
        sender.send(base64.b64decode(frame))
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


def port_is_available(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("0.0.0.0", port))
        except OSError:
            return False
    return True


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
        except (ProcessLookupError, subprocess.TimeoutExpired) as error:
            errors.append(f"stop {name}: {error}")
    finally:
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()


class FirewallIntegrationTest(unittest.TestCase):
    resources = None
    install_signal_handlers = None

    @classmethod
    def close_runtime(cls):
        if cls.resources is not None:
            cls.resources.close()

    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise unittest.SkipTest("firewall integration tests require root")

        cls.resources = ExitStack()
        cls.addClassCleanup(cls.resources.close)
        cls.net = None
        cls.packets = []
        cls.packet_condition = threading.Condition()
        cls.child_processes = []

        cls.resources.callback(cls.verify_network_cleanup)
        network = cls.resources.enter_context(running_firewall())
        cls.bmv2 = network.switch(SWITCH_NAME).bmv2
        cls.namespaces = [host.namespace for host in network.hosts.values()]
        cls.switch_interfaces = [link.b.iface_name for link in network.topology.links]
        cls.log_dir = network.log_dir
        cls.net = network
        configure_switch(cls.net, verify_only=True)
        if cls.install_signal_handlers is not None:
            # Stop capture through the runner before P4Net tears down the links.
            cls.install_signal_handlers()

        cls.resources.callback(cls.stop_children)
        cls.capture_ready = threading.Event()
        cls.sniffer = AsyncSniffer(
            iface=cls.switch_interfaces,
            store=False,
            prn=cls.record_packet,
            started_callback=cls.capture_ready.set,
        )
        cls.resources.callback(cls.stop_capture)
        cls.sniffer.start()
        if not cls.capture_ready.wait(timeout=2):
            raise RuntimeError("packet capture did not become ready")

    @classmethod
    def stop_capture(cls):
        thread = cls.sniffer.thread
        if thread is None:
            return
        if thread.ident is None or thread.is_alive():
            cls.capture_ready.wait(timeout=2)
        if thread.ident is None:
            return
        if cls.sniffer.running:
            cls.sniffer.stop(join=False)
        cls.sniffer.join(timeout=2)
        if thread.is_alive():
            raise AssertionError("packet capture thread remains after cleanup")

    @classmethod
    def stop_children(cls):
        errors = []
        for index, process in enumerate(cls.child_processes):
            stop_process(process, f"test child {index}", errors)
        if errors:
            raise AssertionError("\n".join(errors))

    @classmethod
    def verify_network_cleanup(cls):
        if cls.net is None:
            return

        errors = []
        if cls.bmv2.is_running():
            errors.append("BMv2 process remains after cleanup")
        errors.extend(
            f"namespace {namespace.name} remains"
            for namespace in cls.namespaces if namespace.exists
        )
        interfaces = {name for _, name in socket.if_nameindex()}
        errors.extend(
            f"interface {name} remains" for name in cls.switch_interfaces if name in interfaces
        )
        errors.extend(
            f"port {port} remains in use"
            for port in (P4RUNTIME_PORT, THRIFT_PORT) if not port_is_available(port)
        )
        if cls.log_dir.exists():
            errors.append(f"runtime directory {cls.log_dir} remains")
        if errors:
            raise AssertionError("\n".join(errors))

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
        source = HOST_CONFIG[path["source_host"]]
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

    def send(self, direction, *frames):
        path = self.packet_path(direction)
        host = self.net.host(path["source_host"])
        interface = next(iter(host.interfaces))
        command = [sys.executable, "-c", SEND_FRAME, interface]
        command.extend(base64.b64encode(bytes(frame)).decode("ascii") for frame in frames)
        try:
            host.exec(command, timeout=2, capture_output=True)
        except subprocess.CalledProcessError as error:
            self.fail(f"{direction} packet sender failed: {error.stdout}{error.stderr}")
        except subprocess.TimeoutExpired:
            self.fail(f"{direction} packet sender timed out")

    def forwarded_copies(self, direction, frame):
        path = self.packet_path(direction)
        config = HOST_CONFIG[path["destination_host"]]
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
        config = HOST_CONFIG[path["source_host"]]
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
        return copies[0]

    def assert_forwarded(self, direction, frame, policy):
        self.send(direction, frame)
        self.verify_forwarded(direction, frame, policy)

    def verify_forwarded(self, direction, frame, policy):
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
        destination = HOST_CONFIG[path["destination_host"]]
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
        self.verify_dropped(direction, frame, policy)

    def verify_dropped(self, direction, frame, policy):
        copies = self.egress_copies(direction, frame)
        protocol = self.protocol_name(frame)
        self.assertEqual(
            copies,
            [],
            f"{direction} {protocol} {policy}: expected drop, observed {len(copies)} forwarded packet(s)",
        )

    def assert_forwarded_after_drops(self, direction, probes, reply, policy):
        # Send through one ingress before capture waits consume the flow's timeout.
        self.send(direction, *(frame for frame, _ in probes), reply)
        for frame, description in probes:
            self.wait_for_ingress(direction, frame, description)
        self.verify_forwarded(direction, reply, policy)
        for frame, description in probes:
            self.verify_dropped(direction, frame, description)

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
            process.poll(),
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

        source = HOST_CONFIG["h1" if direction == "inside" else "h3"]
        destination = HOST_CONFIG["h3" if direction == "inside" else "h1"]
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
        inside_ip = HOST_CONFIG["h1"]["ip"].split("/", 1)[0]
        outside_ip = HOST_CONFIG["h3"]["ip"].split("/", 1)[0]
        server = self.net.host("h3").popen(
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
        )
        self.child_processes.append(server)
        client = None
        cleanup_errors = []
        try:
            readable, _, _ = select.select([server.stdout], [], [], 2)
            if not readable:
                self.fail(f"outside {protocol} server did not become ready")
            ready = server.stdout.readline().strip()
            if ready != b"READY":
                output = self.process_output(server, f"outside {protocol} server")
                self.fail(
                    f"outside {protocol} server did not become ready: {ready}{output}"
                )

            client = self.net.host("h1").popen(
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
        source = HOST_CONFIG["h1"]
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
        self.assert_forwarded_after_drops(
            "outside",
            [
                (
                    self.packet("outside", 30900, 80, "A"),
                    "ACK is invalid while waiting for SYN+ACK",
                ),
            ],
            self.packet("outside", 30900, 80, "SA"),
            "valid SYN+ACK after rejected transition",
        )
        self.assert_forwarded_after_drops(
            "inside",
            [
                (
                    self.packet("inside", 30900, 80, "S"),
                    "SYN is invalid while waiting for final ACK",
                ),
            ],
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
        self.assert_forwarded_after_drops(
            "outside",
            [
                (self.packet("outside", 31000, 81, "A"), "wrong external source port"),
                (self.packet("outside", 31001, 80, "A"), "wrong internal destination port"),
                (
                    self.packet("outside", 31000, 80, "A", external_ip="10.0.3.104"),
                    "wrong external source address",
                ),
            ],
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
        self.assert_forwarded_after_drops(
            "outside",
            [
                (
                    self.packet("outside", collision_b, 443, "SA"),
                    f"collision flow B cannot inherit slot {index_b}",
                ),
            ],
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

        time.sleep(UDP_SESSION_TIMEOUT + 0.25)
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

    def test_udp_outbound_activity_refreshes_pseudo_session(self):
        invalid_intervals = []
        # Each timing attempt uses a fresh flow slot.
        for internal_port in (42100, 42101, 42102):
            request = self.udp_packet("inside", internal_port, 9000, payload=b"udp-timed-request-token")
            refresh = self.udp_packet("inside", internal_port, 9000, payload=b"udp-refresh-token")
            response = self.udp_packet("outside", internal_port, 9000, payload=b"udp-after-refresh-token")

            self.send("inside", request)
            time.sleep(1.1)
            self.send("inside", refresh)
            time.sleep(1.1)
            self.send("outside", response)

            checks = (
                ("inside", request, "initial timed UDP request"),
                ("inside", refresh, "outbound UDP refresh packet"),
                ("outside", response, "response survives beyond the original timeout"),
            )
            opened_at, refreshed_at, replied_at = (
                self.wait_for_ingress(*check).time for check in checks
            )
            refresh_age = refreshed_at - opened_at
            response_age = replied_at - refreshed_at
            original_age = replied_at - opened_at

            for check in checks[:2]:
                self.verify_forwarded(*check)
            if (
                0 < refresh_age < UDP_SESSION_TIMEOUT
                and 0 < response_age < UDP_SESSION_TIMEOUT
                and original_age > UDP_SESSION_TIMEOUT
            ):
                self.verify_forwarded(*checks[2])
                return
            invalid_intervals.append(
                f"port {internal_port}: refresh at {refresh_age:.3f}s, "
                f"response {response_age:.3f}s after refresh, {original_age:.3f}s total"
            )

        self.fail("could not exercise the UDP refresh window\n" + "\n".join(invalid_intervals))


class IntegrationInterrupted(KeyboardInterrupt):
    """Stop unittest and carry the exit status to the runner."""


def main():
    with termination_signals(
        signal.SIGINT,
        signal.SIGTERM,
        signal.SIGHUP,
        exit_exception=IntegrationInterrupted,
    ) as install_handlers:
        FirewallIntegrationTest.install_signal_handlers = install_handlers
        try:
            unittest.main(module=__name__)
        except IntegrationInterrupted as interrupted:
            FirewallIntegrationTest.close_runtime()
            raise SystemExit(interrupted.args[0]) from None
        finally:
            FirewallIntegrationTest.install_signal_handlers = None


if __name__ == "__main__":
    main()
