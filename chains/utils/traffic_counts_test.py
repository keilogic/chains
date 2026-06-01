import socket
import sys
import types

fake_netifaces = types.ModuleType('netifaces')
fake_netifaces.AF_INET = 2
fake_netifaces.AF_LINK = 17
sys.modules.setdefault('netifaces', fake_netifaces)

from chains.utils import net_utils, traffic_counts  # noqa: E402


def _packet(src, dst, protocol=6, src_domain='internal', dst_domain='nxdomain'):
    return {
        'packet': {
            'type': 'IP',
            'p': protocol,
            'src': net_utils.str_to_inet(src),
            'dst': net_utils.str_to_inet(dst),
            'src_domain': src_domain,
            'dst_domain': dst_domain,
        }
    }


def test_count_external_hosts_counts_only_outbound_external_destinations():
    packets = [
        _packet('192.168.1.10', '93.184.216.34', dst_domain='example.com'),
        _packet('192.168.1.10', '93.184.216.34', dst_domain='example.com'),
        _packet('93.184.216.34', '192.168.1.10', src_domain='example.com'),
        _packet('192.168.1.10', '10.0.0.15', dst_domain='internal'),
        _packet('192.168.1.10', '224.0.0.251', dst_domain='multicast_dns'),
    ]

    assert traffic_counts.count_external_hosts(packets) == {'example.com': 2}


def test_count_external_hosts_falls_back_to_ip_when_rdns_is_missing():
    packets = [_packet('192.168.1.10', '145.254.160.237')]

    assert traffic_counts.count_external_hosts(packets) == {'145.254.160.237': 1}


def test_protocol_counts_use_known_names_and_numeric_fallbacks():
    packets = [
        _packet('192.168.1.10', '93.184.216.34', protocol=6),
        _packet('192.168.1.10', '93.184.216.34', protocol=17),
        _packet('192.168.1.10', '93.184.216.34', protocol=99),
        {'packet': {'type': 'ARP'}},
    ]

    assert traffic_counts.count_protocols(packets) == {
        'TCP': 1,
        'UDP': 1,
        'IP/99': 1,
        'ARP': 1,
    }


def test_external_host_handles_ipv6_addresses():
    packet = {
        'packet': {
            'type': 'IP6',
            'p': 6,
            'src': socket.inet_pton(socket.AF_INET6, 'fd00::1'),
            'dst': socket.inet_pton(socket.AF_INET6, '2001:4860:4860::8888'),
            'src_domain': 'internal',
            'dst_domain': 'dns.google',
        }
    }

    assert traffic_counts.external_destination_host(packet) == 'dns.google'
