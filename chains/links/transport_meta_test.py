import dpkt

from chains.links.transport_meta import TransportMeta


def _packet(transport):
    return {
        'packet': {'data': transport},
        'transport': None,
    }


def test_raw_bytes_are_left_unclassified():
    meta = TransportMeta()
    meta.input_stream = [_packet(b'\x00\x01\x02')]

    result = next(meta.output_stream)

    assert result['transport'] is None


def test_tcp_transport_metadata_is_preserved():
    tcp = dpkt.tcp.TCP(sport=12345, dport=80, flags=dpkt.tcp.TH_SYN, data=b'hello')
    meta = TransportMeta()
    meta.input_stream = [_packet(tcp)]

    result = next(meta.output_stream)

    assert result['transport']['type'] == 'TCP'
    assert result['transport']['flags'] == ['syn']
    assert result['transport']['data'] == b'hello'
