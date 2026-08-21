"""Deterministic three-host topology for the P4 firewall."""

from mininet.node import Host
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
