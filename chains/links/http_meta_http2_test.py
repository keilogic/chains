"""Tests for HTTP/2 metadata extraction."""

from chains.links.http_meta import HTTPMeta


def _flow(payload, direction='CTS', sport=12345, dport=80):
    return {
        'payload': payload,
        'direction': direction,
        'protocol': 'TCP',
        'sport': sport,
        'dport': dport,
    }


def _settings_frame():
    return b'\x00\x00\x00\x04\x00\x00\x00\x00\x00'


def test_http2_preface_and_settings_frame_are_reported():
    http = HTTPMeta()
    http.input_stream = [_flow(HTTPMeta.HTTP2_PREFACE + _settings_frame())]

    result = list(http.output_stream)[0]

    assert result['http']['type'] == 'HTTP2'
    assert result['http']['data']['preface'] is True
    assert result['http']['data']['frame_count'] == 1
    assert result['http']['data']['frames'][0]['type'] == 'SETTINGS'
    assert result['http']['data']['frames'][0]['stream_id'] == 0


def test_http2_server_settings_frame_is_reported_on_http_port():
    http = HTTPMeta()
    http.input_stream = [_flow(_settings_frame(), direction='STC', sport=80, dport=12345)]

    result = list(http.output_stream)[0]

    assert result['http']['type'] == 'HTTP2'
    assert result['http']['data']['preface'] is False
    assert result['http']['data']['frames'][0]['type'] == 'SETTINGS'


def test_non_http2_payload_is_left_unclassified():
    http = HTTPMeta()
    http.input_stream = [_flow(b'not http/2 bytes')]

    result = list(http.output_stream)[0]

    assert result['http'] is None
