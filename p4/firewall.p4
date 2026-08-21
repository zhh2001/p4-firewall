#include <core.p4>
#include <v1model.p4>

typedef bit<48> mac_addr_t;

const bit<16> ETHERTYPE_IPV4 = 0x0800;
const bit<4> IPV4_VERSION = 4;
const bit<4> IPV4_IHL_NO_OPTIONS = 5;
const bit<8> IP_PROTOCOL_TCP = 6;
const bit<8> IP_PROTOCOL_UDP = 17;

const bit<2> ZONE_UNKNOWN = 0;
const bit<2> ZONE_INSIDE = 1;
const bit<2> ZONE_OUTSIDE = 2;

const bit<2> ACL_NO_DECISION = 0;
const bit<2> ACL_ALLOW = 1;
const bit<2> ACL_DROP = 2;

header ethernet_t {
    mac_addr_t dst_addr;
    mac_addr_t src_addr;
    bit<16> ether_type;
}

header ipv4_t {
    bit<4> version;
    bit<4> ihl;
    bit<8> diffserv;
    bit<16> total_len;
    bit<16> identification;
    bit<3> flags;
    bit<13> fragment_offset;
    bit<8> ttl;
    bit<8> protocol;
    bit<16> checksum;
    bit<32> src_addr;
    bit<32> dst_addr;
}

header tcp_t {
    bit<16> src_port;
    bit<16> dst_port;
    bit<32> seq_no;
    bit<32> ack_no;
    bit<4> data_offset;
    bit<3> reserved;
    bit<9> flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgent_ptr;
}

header udp_t {
    bit<16> src_port;
    bit<16> dst_port;
    bit<16> length;
    bit<16> checksum;
}

struct headers_t {
    ethernet_t ethernet;
    ipv4_t ipv4;
    tcp_t tcp;
    udp_t udp;
}

struct metadata_t {
    bit<2> ingress_zone;
    bit<2> egress_zone;
    bit<16> l4_src_port;
    bit<16> l4_dst_port;
    bit<2> acl_decision;
    bit<1> zone_hit;
    bit<1> route_hit;
    bit<1> forwarded;
}

parser ParserImpl(
        packet_in packet,
        out headers_t hdr,
        inout metadata_t meta,
        inout standard_metadata_t standard_metadata) {
    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.ether_type) {
            ETHERTYPE_IPV4: parse_ipv4;
            default: accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition select(hdr.ipv4.version, hdr.ipv4.ihl, hdr.ipv4.protocol) {
            (IPV4_VERSION, IPV4_IHL_NO_OPTIONS, IP_PROTOCOL_TCP): parse_tcp;
            (IPV4_VERSION, IPV4_IHL_NO_OPTIONS, IP_PROTOCOL_UDP): parse_udp;
            default: accept;
        }
    }

    state parse_tcp {
        packet.extract(hdr.tcp);
        transition accept;
    }

    state parse_udp {
        packet.extract(hdr.udp);
        transition accept;
    }
}

control VerifyChecksumImpl(inout headers_t hdr, inout metadata_t meta) {
    apply {
        verify_checksum(
            hdr.ipv4.isValid(),
            {
                hdr.ipv4.version,
                hdr.ipv4.ihl,
                hdr.ipv4.diffserv,
                hdr.ipv4.total_len,
                hdr.ipv4.identification,
                hdr.ipv4.flags,
                hdr.ipv4.fragment_offset,
                hdr.ipv4.ttl,
                hdr.ipv4.protocol,
                hdr.ipv4.src_addr,
                hdr.ipv4.dst_addr
            },
            hdr.ipv4.checksum,
            HashAlgorithm.csum16);
    }
}

control MyIngress(
        inout headers_t hdr,
        inout metadata_t meta,
        inout standard_metadata_t standard_metadata) {
    action set_zone(bit<2> zone) {
        meta.ingress_zone = zone;
        meta.zone_hit = 1;
    }

    action route_ipv4(
            mac_addr_t dst_mac,
            mac_addr_t src_mac,
            bit<9> port,
            bit<2> dst_zone) {
        hdr.ethernet.dst_addr = dst_mac;
        hdr.ethernet.src_addr = src_mac;
        standard_metadata.egress_spec = port;
        meta.egress_zone = dst_zone;
        meta.route_hit = 1;
    }

    action acl_allow() {
        meta.acl_decision = ACL_ALLOW;
    }

    action acl_drop() {
        meta.acl_decision = ACL_DROP;
    }

    table ingress_zone {
        key = {
            standard_metadata.ingress_port: exact;
        }
        actions = {
            set_zone;
            NoAction;
        }
        size = 4;
        default_action = NoAction();
    }

    table ipv4_lpm {
        key = {
            hdr.ipv4.dst_addr: lpm;
        }
        actions = {
            route_ipv4;
            NoAction;
        }
        size = 32;
        default_action = NoAction();
    }

    table static_acl {
        key = {
            meta.ingress_zone: ternary;
            meta.egress_zone: ternary;
            hdr.ipv4.src_addr: ternary;
            hdr.ipv4.dst_addr: ternary;
            hdr.ipv4.protocol: ternary;
            meta.l4_src_port: ternary;
            meta.l4_dst_port: ternary;
        }
        actions = {
            acl_allow;
            acl_drop;
            NoAction;
        }
        size = 128;
        default_action = NoAction();
    }

    apply {
        meta.ingress_zone = ZONE_UNKNOWN;
        meta.egress_zone = ZONE_UNKNOWN;
        meta.l4_src_port = 0;
        meta.l4_dst_port = 0;
        meta.acl_decision = ACL_NO_DECISION;
        meta.zone_hit = 0;
        meta.route_hit = 0;
        meta.forwarded = 0;

        if (standard_metadata.parser_error != error.NoError) {
            mark_to_drop(standard_metadata);
        } else if (!hdr.ipv4.isValid() ||
                   (hdr.ipv4.protocol == IP_PROTOCOL_TCP &&
                    (!hdr.tcp.isValid() || hdr.udp.isValid())) ||
                   (hdr.ipv4.protocol == IP_PROTOCOL_UDP &&
                    (!hdr.udp.isValid() || hdr.tcp.isValid())) ||
                   (hdr.ipv4.protocol != IP_PROTOCOL_TCP &&
                    hdr.ipv4.protocol != IP_PROTOCOL_UDP)) {
            mark_to_drop(standard_metadata);
        } else if (standard_metadata.checksum_error == 1) {
            mark_to_drop(standard_metadata);
        } else if (hdr.ipv4.version != IPV4_VERSION ||
                   hdr.ipv4.ihl != IPV4_IHL_NO_OPTIONS ||
                   hdr.ipv4.total_len < 20) {
            mark_to_drop(standard_metadata);
        } else if ((hdr.ipv4.flags & 4) != 0 ||
                   (hdr.ipv4.flags & 1) != 0 ||
                   hdr.ipv4.fragment_offset != 0) {
            mark_to_drop(standard_metadata);
        } else if (((bit<32>) hdr.ipv4.total_len + 14) >
                   standard_metadata.packet_length) {
            mark_to_drop(standard_metadata);
        } else if (hdr.tcp.isValid() &&
                   (hdr.tcp.data_offset < 5 ||
                    hdr.tcp.reserved != 0 ||
                    (bit<32>) hdr.ipv4.total_len <
                        ((bit<32>) 20 +
                         ((bit<32>) hdr.tcp.data_offset << 2)))) {
            mark_to_drop(standard_metadata);
        } else if (hdr.udp.isValid() &&
                   (hdr.udp.length < 8 ||
                    ((bit<32>) hdr.udp.length + 20) !=
                        (bit<32>) hdr.ipv4.total_len)) {
            mark_to_drop(standard_metadata);
        } else if (hdr.ipv4.ttl <= 1) {
            mark_to_drop(standard_metadata);
        } else {
            if (hdr.tcp.isValid()) {
                meta.l4_src_port = hdr.tcp.src_port;
                meta.l4_dst_port = hdr.tcp.dst_port;
            } else {
                meta.l4_src_port = hdr.udp.src_port;
                meta.l4_dst_port = hdr.udp.dst_port;
            }

            ingress_zone.apply();
            if (meta.zone_hit == 0) {
                mark_to_drop(standard_metadata);
            } else {
                ipv4_lpm.apply();
                if (meta.route_hit == 0) {
                    mark_to_drop(standard_metadata);
                } else {
                    static_acl.apply();
                    if (meta.acl_decision == ACL_DROP) {
                        mark_to_drop(standard_metadata);
                    } else if (meta.ingress_zone == ZONE_INSIDE &&
                               (meta.egress_zone == ZONE_INSIDE ||
                                (meta.egress_zone == ZONE_OUTSIDE &&
                                 meta.acl_decision == ACL_ALLOW))) {
                        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
                        meta.forwarded = 1;
                    } else {
                        mark_to_drop(standard_metadata);
                    }
                }
            }
        }
    }
}

control MyEgress(
        inout headers_t hdr,
        inout metadata_t meta,
        inout standard_metadata_t standard_metadata) {
    apply { }
}

control ComputeChecksumImpl(inout headers_t hdr, inout metadata_t meta) {
    apply {
        update_checksum(
            meta.forwarded == 1,
            {
                hdr.ipv4.version,
                hdr.ipv4.ihl,
                hdr.ipv4.diffserv,
                hdr.ipv4.total_len,
                hdr.ipv4.identification,
                hdr.ipv4.flags,
                hdr.ipv4.fragment_offset,
                hdr.ipv4.ttl,
                hdr.ipv4.protocol,
                hdr.ipv4.src_addr,
                hdr.ipv4.dst_addr
            },
            hdr.ipv4.checksum,
            HashAlgorithm.csum16);
    }
}

control DeparserImpl(packet_out packet, in headers_t hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
        packet.emit(hdr.udp);
    }
}

V1Switch(
    ParserImpl(),
    VerifyChecksumImpl(),
    MyIngress(),
    MyEgress(),
    ComputeChecksumImpl(),
    DeparserImpl()
) main;
