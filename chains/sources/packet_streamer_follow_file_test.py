"""Tests for PacketStreamer pcap-file follow mode."""
import sys
import types


class _PcapError(Exception):
    pass


class _Header(object):
    def __init__(self, seconds, microseconds):
        self._seconds = seconds
        self._microseconds = microseconds

    def getts(self):
        return self._seconds, self._microseconds


class _FakePcap(object):
    def __init__(self, packets):
        self._packets = packets
        self._index = 0
        self.filter = None

    def next(self):
        if self._index >= len(self._packets):
            return None, None
        packet = self._packets[self._index]
        self._index += 1
        return packet

    def setfilter(self, bpf):
        self.filter = bpf

    def stats(self):
        return len(self._packets), 0, 0


_snapshots = []
_open_count = [0]


def _open_offline(_):
    index = min(_open_count[0], len(_snapshots) - 1)
    _open_count[0] += 1
    return _FakePcap(_snapshots[index])


_fake_pcapy = types.ModuleType('pcapy')
_fake_pcapy.PcapError = _PcapError
_fake_pcapy.open_offline = _open_offline
_fake_pcapy.open_live = lambda *_, **__: _FakePcap([])
_fake_pcapy.findalldevs = lambda: ['eth0']


def _load_packet_streamer():
    sys.modules['pcapy'] = _fake_pcapy
    sys.modules.pop('chains.sources.packet_streamer', None)
    from chains.sources.packet_streamer import PacketStreamer
    return PacketStreamer


def test_follow_file_reopens_and_skips_previously_yielded_packets(tmpdir):
    PacketStreamer = _load_packet_streamer()
    pcap_path = str(tmpdir.join('live.pcap'))
    with open(pcap_path, 'wb') as pcap_file:
        pcap_file.write(b'pcap-header-and-one-packet')

    _open_count[0] = 0
    _snapshots[:] = [
        [(_Header(1, 100), b'packet-one')],
        [(_Header(1, 100), b'packet-one'), (_Header(2, 200), b'packet-two')],
    ]

    streamer = PacketStreamer(iface_name=pcap_path, max_packets=2, follow_file=True, follow_sleep=0,
                              follow_timeout=0.01)
    packets = streamer.output_stream

    first_packet = next(packets)
    with open(pcap_path, 'ab') as pcap_file:
        pcap_file.write(b'appended-packet')
    second_packet = next(packets)

    assert first_packet['raw_buf'] == b'packet-one'
    assert first_packet['packet_num'] == 0
    assert second_packet['raw_buf'] == b'packet-two'
    assert second_packet['packet_num'] == 1
    assert _open_count[0] == 2
