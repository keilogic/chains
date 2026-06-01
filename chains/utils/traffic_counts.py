"""Helpers for summarizing packet streams."""
from __future__ import print_function

from collections import Counter

from chains.utils import compat, net_utils


PROTOCOL_NAMES = {
    1: 'ICMP',
    6: 'TCP',
    17: 'UDP',
    41: 'IPv6',
    47: 'GRE',
    50: 'ESP',
    51: 'AH',
    58: 'ICMP6',
    132: 'SCTP',
}


def protocol_name(packet):
    """Return a readable protocol name for packet metadata."""
    packet_meta = packet.get('packet', {})
    packet_type = packet_meta.get('type') or 'UNKNOWN'
    protocol = packet_meta.get('p')

    if protocol is None:
        return packet_type

    return PROTOCOL_NAMES.get(protocol, '%s/%s' % (packet_type, protocol))


def _endpoint_host(packet_meta, endpoint):
    """Return the printable host name or IP address for an endpoint."""
    ip_value = packet_meta.get(endpoint)
    if ip_value is None:
        return None

    ip_address = net_utils.inet_to_str(ip_value)
    domain = packet_meta.get(endpoint + '_domain')
    if domain and domain not in ('internal', 'nxdomain'):
        return domain
    return ip_address


def _is_external_ip(ip_address):
    """Return True for routable/special external addresses."""
    return not net_utils.is_internal(ip_address) and not net_utils.is_special(ip_address)


def external_destination_host(packet):
    """Return the external destination host for an outbound packet.

    Internal-to-external packets are counted as local traffic hitting an external
    host. External-to-internal responses are intentionally skipped so long-lived
    downloads do not dominate "hosts being hit" counts.
    """
    packet_meta = packet.get('packet', {})
    src = packet_meta.get('src')
    dst = packet_meta.get('dst')
    if src is None or dst is None:
        return None

    src_ip = net_utils.inet_to_str(src)
    dst_ip = net_utils.inet_to_str(dst)
    if net_utils.is_internal(src_ip) and _is_external_ip(dst_ip):
        return _endpoint_host(packet_meta, 'dst')
    return None


def count_protocols(packet_stream):
    """Count protocol names seen in the packet stream."""
    counts = Counter()
    for packet in packet_stream:
        counts[protocol_name(packet)] += 1
    return counts


def count_external_hosts(packet_stream):
    """Count external destination hosts in the packet stream."""
    counts = Counter()
    for packet in packet_stream:
        host = external_destination_host(packet)
        if host:
            counts[host] += 1
    return counts


def sorted_counts(counts):
    """Return count pairs sorted by descending count, then name."""
    return sorted(compat.iteritems(counts), key=lambda item: (-item[1], item[0]))
