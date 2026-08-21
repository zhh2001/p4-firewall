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

const bit<9> TCP_FLAG_FIN = 0x001;
const bit<9> TCP_FLAG_SYN = 0x002;
const bit<9> TCP_FLAG_RST = 0x004;
const bit<9> TCP_FLAG_ACK = 0x010;

const bit<3> FLOW_STATE_NONE = 0;
const bit<3> TCP_STATE_SYN_SENT = 1;
const bit<3> TCP_STATE_SYN_REPLIED = 2;
const bit<3> TCP_STATE_ESTABLISHED = 3;
const bit<3> UDP_STATE_ACTIVE = 4;

const bit<32> FLOW_TABLE_SIZE = 1024;
const bit<48> TCP_HANDSHAKE_TIMEOUT_US = 2000000;
const bit<48> TCP_ESTABLISHED_TIMEOUT_US = 3000000;
const bit<48> UDP_TIMEOUT_US = 2000000;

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
    bit<32> internal_ip;
    bit<32> external_ip;
    bit<16> internal_port;
    bit<16> external_port;
    bit<32> flow_index;
    bit<1> state_allowed;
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
    register<bit<32>>(FLOW_TABLE_SIZE) flow_internal_ip;
    register<bit<32>>(FLOW_TABLE_SIZE) flow_external_ip;
    register<bit<16>>(FLOW_TABLE_SIZE) flow_internal_port;
    register<bit<16>>(FLOW_TABLE_SIZE) flow_external_port;
    register<bit<8>>(FLOW_TABLE_SIZE) flow_protocol;
    register<bit<3>>(FLOW_TABLE_SIZE) flow_state;
    register<bit<48>>(FLOW_TABLE_SIZE) flow_last_seen;

    bit<32> stored_internal_ip;
    bit<32> stored_external_ip;
    bit<16> stored_internal_port;
    bit<16> stored_external_port;
    bit<8> stored_protocol;
    bit<3> stored_state;
    bit<48> stored_last_seen;
    bit<48> flow_age;
    bit<1> key_matches;
    bit<3> initial_state;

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

    action process_flow_state() {
        flow_state.read(stored_state, meta.flow_index);
        flow_internal_ip.read(stored_internal_ip, meta.flow_index);
        flow_external_ip.read(stored_external_ip, meta.flow_index);
        flow_internal_port.read(stored_internal_port, meta.flow_index);
        flow_external_port.read(stored_external_port, meta.flow_index);
        flow_protocol.read(stored_protocol, meta.flow_index);
        flow_last_seen.read(stored_last_seen, meta.flow_index);

        key_matches = 0;
        if (stored_state == FLOW_STATE_NONE) {
            key_matches = 1;
        } else if (stored_internal_ip == meta.internal_ip &&
                   stored_external_ip == meta.external_ip &&
                   stored_internal_port == meta.internal_port &&
                   stored_external_port == meta.external_port &&
                   stored_protocol == hdr.ipv4.protocol) {
            key_matches = 1;
            flow_age = standard_metadata.ingress_global_timestamp -
                stored_last_seen;
            if (((stored_state == TCP_STATE_SYN_SENT ||
                  stored_state == TCP_STATE_SYN_REPLIED) &&
                 flow_age > TCP_HANDSHAKE_TIMEOUT_US) ||
                (stored_state == TCP_STATE_ESTABLISHED &&
                 flow_age > TCP_ESTABLISHED_TIMEOUT_US) ||
                (stored_state == UDP_STATE_ACTIVE &&
                 flow_age > UDP_TIMEOUT_US)) {
                flow_state.write(meta.flow_index, FLOW_STATE_NONE);
                stored_state = FLOW_STATE_NONE;
            }
        }

        if (key_matches == 1) {
            if (stored_state == FLOW_STATE_NONE) {
                initial_state = FLOW_STATE_NONE;
                if (meta.ingress_zone == ZONE_INSIDE &&
                    meta.acl_decision == ACL_ALLOW) {
                    if (hdr.tcp.isValid() &&
                        hdr.tcp.flags == TCP_FLAG_SYN) {
                        initial_state = TCP_STATE_SYN_SENT;
                    } else if (hdr.udp.isValid()) {
                        initial_state = UDP_STATE_ACTIVE;
                    }
                }

                if (initial_state != FLOW_STATE_NONE) {
                    flow_internal_ip.write(
                        meta.flow_index, meta.internal_ip);
                    flow_external_ip.write(
                        meta.flow_index, meta.external_ip);
                    flow_internal_port.write(
                        meta.flow_index, meta.internal_port);
                    flow_external_port.write(
                        meta.flow_index, meta.external_port);
                    flow_protocol.write(meta.flow_index, hdr.ipv4.protocol);
                    flow_last_seen.write(
                        meta.flow_index,
                        standard_metadata.ingress_global_timestamp);
                    flow_state.write(meta.flow_index, initial_state);
                    meta.state_allowed = 1;
                }
            } else if (stored_state == UDP_STATE_ACTIVE &&
                       hdr.udp.isValid()) {
                flow_last_seen.write(
                    meta.flow_index,
                    standard_metadata.ingress_global_timestamp);
                meta.state_allowed = 1;
            } else if (hdr.tcp.isValid()) {
                if ((stored_state == TCP_STATE_SYN_SENT ||
                     stored_state == TCP_STATE_SYN_REPLIED ||
                     stored_state == TCP_STATE_ESTABLISHED) &&
                    (hdr.tcp.flags == TCP_FLAG_RST ||
                     hdr.tcp.flags ==
                        (TCP_FLAG_RST | TCP_FLAG_ACK))) {
                    flow_state.write(meta.flow_index, FLOW_STATE_NONE);
                    flow_last_seen.write(meta.flow_index, (bit<48>) 0);
                    meta.state_allowed = 1;
                } else if (stored_state == TCP_STATE_SYN_SENT &&
                           meta.ingress_zone == ZONE_INSIDE &&
                           hdr.tcp.flags == TCP_FLAG_SYN) {
                    flow_last_seen.write(
                        meta.flow_index,
                        standard_metadata.ingress_global_timestamp);
                    meta.state_allowed = 1;
                } else if (stored_state == TCP_STATE_SYN_SENT &&
                           meta.ingress_zone == ZONE_OUTSIDE &&
                           hdr.tcp.flags ==
                                (TCP_FLAG_SYN | TCP_FLAG_ACK)) {
                    flow_last_seen.write(
                        meta.flow_index,
                        standard_metadata.ingress_global_timestamp);
                    flow_state.write(
                        meta.flow_index, TCP_STATE_SYN_REPLIED);
                    meta.state_allowed = 1;
                } else if (stored_state == TCP_STATE_SYN_REPLIED &&
                           meta.ingress_zone == ZONE_OUTSIDE &&
                           hdr.tcp.flags ==
                                (TCP_FLAG_SYN | TCP_FLAG_ACK)) {
                    flow_last_seen.write(
                        meta.flow_index,
                        standard_metadata.ingress_global_timestamp);
                    meta.state_allowed = 1;
                } else if (stored_state == TCP_STATE_SYN_REPLIED &&
                           meta.ingress_zone == ZONE_INSIDE &&
                           (hdr.tcp.flags &
                            (TCP_FLAG_SYN | TCP_FLAG_FIN |
                             TCP_FLAG_RST | TCP_FLAG_ACK)) == TCP_FLAG_ACK) {
                    flow_last_seen.write(
                        meta.flow_index,
                        standard_metadata.ingress_global_timestamp);
                    flow_state.write(
                        meta.flow_index, TCP_STATE_ESTABLISHED);
                    meta.state_allowed = 1;
                } else if (stored_state == TCP_STATE_ESTABLISHED &&
                           (hdr.tcp.flags &
                            (TCP_FLAG_SYN | TCP_FLAG_FIN |
                             TCP_FLAG_RST | TCP_FLAG_ACK)) ==
                                (TCP_FLAG_FIN | TCP_FLAG_ACK)) {
                    flow_state.write(meta.flow_index, FLOW_STATE_NONE);
                    flow_last_seen.write(meta.flow_index, (bit<48>) 0);
                    meta.state_allowed = 1;
                } else if (stored_state == TCP_STATE_ESTABLISHED &&
                           (hdr.tcp.flags &
                            (TCP_FLAG_SYN | TCP_FLAG_FIN |
                             TCP_FLAG_RST | TCP_FLAG_ACK)) == TCP_FLAG_ACK) {
                    flow_last_seen.write(
                        meta.flow_index,
                        standard_metadata.ingress_global_timestamp);
                    meta.state_allowed = 1;
                }
            }
        }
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
        meta.internal_ip = 0;
        meta.external_ip = 0;
        meta.internal_port = 0;
        meta.external_port = 0;
        meta.flow_index = 0;
        meta.state_allowed = 0;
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
                               meta.egress_zone == ZONE_INSIDE) {
                        meta.forwarded = 1;
                    } else if ((hdr.tcp.isValid() || hdr.udp.isValid()) &&
                               ((meta.ingress_zone == ZONE_INSIDE &&
                                 meta.egress_zone == ZONE_OUTSIDE) ||
                                (meta.ingress_zone == ZONE_OUTSIDE &&
                                 meta.egress_zone == ZONE_INSIDE))) {
                        if (meta.ingress_zone == ZONE_INSIDE) {
                            meta.internal_ip = hdr.ipv4.src_addr;
                            meta.external_ip = hdr.ipv4.dst_addr;
                            meta.internal_port = meta.l4_src_port;
                            meta.external_port = meta.l4_dst_port;
                        } else {
                            meta.internal_ip = hdr.ipv4.dst_addr;
                            meta.external_ip = hdr.ipv4.src_addr;
                            meta.internal_port = meta.l4_dst_port;
                            meta.external_port = meta.l4_src_port;
                        }

                        hash(
                            meta.flow_index,
                            HashAlgorithm.crc32,
                            (bit<32>) 0,
                            {
                                meta.internal_ip,
                                meta.external_ip,
                                meta.internal_port,
                                meta.external_port,
                                hdr.ipv4.protocol
                            },
                            FLOW_TABLE_SIZE);

                        process_flow_state();

                        if (meta.state_allowed == 1) {
                            meta.forwarded = 1;
                        } else {
                            mark_to_drop(standard_metadata);
                        }
                    } else {
                        mark_to_drop(standard_metadata);
                    }

                    if (meta.forwarded == 1) {
                        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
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
