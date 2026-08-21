import importlib.util
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
P4INFO = ROOT / "build" / "firewall.p4info.txtpb"
BMV2_JSON = ROOT / "build" / "firewall.json"
TOPOLOGY = ROOT / "mininet" / "topology.py"


def load_topology_module():
    spec = importlib.util.spec_from_file_location("firewall_topology", TOPOLOGY)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {TOPOLOGY}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PipelineArtifactsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p4info = P4INFO.read_text(encoding="utf-8")
        cls.bmv2 = json.loads(BMV2_JSON.read_text(encoding="utf-8"))

    def test_p4info_exposes_zone_and_route_configuration(self):
        for value in (
            'arch: "v1model"',
            'name: "MyIngress.ingress_zone"',
            'name: "standard_metadata.ingress_port"',
            'name: "MyIngress.ipv4_lpm"',
            'name: "hdr.ipv4.dst_addr"',
            'name: "MyIngress.set_zone"',
            'name: "MyIngress.route_ipv4"',
            'name: "dst_mac"',
            'name: "src_mac"',
            'name: "port"',
            'name: "dst_zone"',
        ):
            with self.subTest(value=value):
                self.assertIn(value, self.p4info)

        self.assertIn("match_type: EXACT", self.p4info)
        self.assertIn("match_type: LPM", self.p4info)

    def test_p4info_exposes_static_acl(self):
        for value in (
            'name: "MyIngress.static_acl"',
            'name: "meta.ingress_zone"',
            'name: "meta.egress_zone"',
            'name: "hdr.ipv4.src_addr"',
            'name: "hdr.ipv4.dst_addr"',
            'name: "hdr.ipv4.protocol"',
            'name: "meta.l4_src_port"',
            'name: "meta.l4_dst_port"',
            'name: "MyIngress.acl_allow"',
            'name: "MyIngress.acl_drop"',
        ):
            with self.subTest(value=value):
                self.assertIn(value, self.p4info)

        self.assertEqual(self.p4info.count("match_type: TERNARY"), 7)

    def test_bmv2_json_contains_expected_parser_paths(self):
        states = {
            state["name"]
            for parser in self.bmv2["parsers"]
            for state in parser["parse_states"]
        }
        self.assertTrue(
            {"start", "parse_ipv4", "parse_tcp", "parse_udp"}.issubset(states)
        )

        headers = {header["name"] for header in self.bmv2["headers"]}
        self.assertTrue({"ethernet", "ipv4", "tcp", "udp"}.issubset(headers))

    def test_bmv2_json_contains_zone_and_route_tables(self):
        tables = {
            table["name"]: table
            for pipeline in self.bmv2["pipelines"]
            for table in pipeline["tables"]
        }

        zone = tables["MyIngress.ingress_zone"]
        self.assertEqual(zone["key"][0]["match_type"], "exact")
        self.assertEqual(
            zone["key"][0]["target"], ["standard_metadata", "ingress_port"]
        )
        self.assertIn("MyIngress.set_zone", zone["actions"])

        route = tables["MyIngress.ipv4_lpm"]
        self.assertEqual(route["key"][0]["match_type"], "lpm")
        self.assertEqual(route["key"][0]["target"], ["ipv4", "dst_addr"])
        self.assertIn("MyIngress.route_ipv4", route["actions"])

    def test_bmv2_json_contains_static_acl(self):
        tables = {
            table["name"]: table
            for pipeline in self.bmv2["pipelines"]
            for table in pipeline["tables"]
        }
        acl = tables["MyIngress.static_acl"]

        self.assertEqual(acl["max_size"], 128)
        self.assertEqual(
            [key["name"] for key in acl["key"]],
            [
                "meta.ingress_zone",
                "meta.egress_zone",
                "hdr.ipv4.src_addr",
                "hdr.ipv4.dst_addr",
                "hdr.ipv4.protocol",
                "meta.l4_src_port",
                "meta.l4_dst_port",
            ],
        )
        self.assertTrue(all(key["match_type"] == "ternary" for key in acl["key"]))
        self.assertEqual(
            acl["actions"],
            ["MyIngress.acl_allow", "MyIngress.acl_drop", "NoAction"],
        )

        actions = {action["name"]: action for action in self.bmv2["actions"]}
        self.assertEqual(actions["MyIngress.acl_allow"]["runtime_data"], [])
        self.assertEqual(actions["MyIngress.acl_drop"]["runtime_data"], [])
        for name, decision in (
            ("MyIngress.acl_allow", "0x01"),
            ("MyIngress.acl_drop", "0x02"),
        ):
            primitive = actions[name]["primitives"]
            self.assertEqual(len(primitive), 1)
            self.assertEqual(primitive[0]["op"], "assign")
            self.assertEqual(
                primitive[0]["parameters"],
                [
                    {
                        "type": "field",
                        "value": ["scalars", "metadata_t.acl_decision"],
                    },
                    {"type": "hexstr", "value": decision},
                ],
            )

    def test_bmv2_json_verifies_and_updates_ipv4_checksum(self):
        ipv4_checksums = [
            checksum
            for checksum in self.bmv2["checksums"]
            if checksum["target"] == ["ipv4", "checksum"]
        ]
        self.assertTrue(any(checksum["verify"] for checksum in ipv4_checksums))
        self.assertTrue(any(checksum["update"] for checksum in ipv4_checksums))

        calculation_by_name = {
            calculation["name"]: calculation
            for calculation in self.bmv2["calculations"]
        }
        for checksum in ipv4_checksums:
            self.assertEqual(
                calculation_by_name[checksum["calculation"]]["algo"], "csum16"
            )

    def test_bmv2_json_has_fail_closed_and_forwarding_primitives(self):
        primitives = [
            primitive
            for action in self.bmv2["actions"]
            for primitive in action.get("primitives", [])
        ]
        self.assertTrue(any(item["op"] == "mark_to_drop" for item in primitives))

        route_action = next(
            action
            for action in self.bmv2["actions"]
            if action["name"] == "MyIngress.route_ipv4"
        )
        assigned_fields = {
            tuple(primitive["parameters"][0]["value"])
            for primitive in route_action["primitives"]
            if primitive["op"] == "assign"
        }
        self.assertTrue(
            {
                ("ethernet", "dst_addr"),
                ("ethernet", "src_addr"),
                ("standard_metadata", "egress_spec"),
            }.issubset(assigned_fields)
        )

        ttl_assignments = [
            primitive
            for primitive in primitives
            if primitive["op"] == "assign"
            and primitive["parameters"][0]
            == {"type": "field", "value": ["ipv4", "ttl"]}
        ]
        self.assertEqual(len(ttl_assignments), 1)
        self.assertEqual(ttl_assignments[0]["parameters"][1]["type"], "expression")


class TopologyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = load_topology_module()
        cls.topology = cls.module.FirewallTopo()

    def test_nodes_and_switch_ports_are_deterministic(self):
        self.assertEqual(self.topology.hosts(), ["h1", "h2", "h3"])
        self.assertEqual(self.topology.switches(), ["s1"])
        self.assertEqual(self.topology.port("h1", "s1"), (0, 1))
        self.assertEqual(self.topology.port("h2", "s1"), (0, 2))
        self.assertEqual(self.topology.port("h3", "s1"), (0, 3))

    def test_host_addresses_are_deterministic(self):
        expected = {
            "h1": ("10.0.1.1/24", "02:00:00:00:01:01"),
            "h2": ("10.0.2.1/24", "02:00:00:00:02:01"),
            "h3": ("10.0.3.1/24", "02:00:00:00:03:01"),
        }
        for host, (ip_address, mac_address) in expected.items():
            with self.subTest(host=host):
                info = self.topology.nodeInfo(host)
                self.assertEqual(info["ip"], ip_address)
                self.assertEqual(info["mac"], mac_address)

    def test_zone_and_runtime_constants_are_deterministic(self):
        self.assertEqual(self.module.INSIDE_PORTS, (1, 2))
        self.assertEqual(self.module.OUTSIDE_PORTS, (3,))
        self.assertEqual(self.module.DEVICE_ID, 1)
        self.assertEqual(self.module.P4RUNTIME_PORT, 9559)
        self.assertEqual(self.module.THRIFT_PORT, 9090)


if __name__ == "__main__":
    unittest.main()
