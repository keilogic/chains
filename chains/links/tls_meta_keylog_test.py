"""Tests for TLSMeta keylog-backed decryption."""
import binascii
import struct

from Crypto.Cipher import AES

from chains.links.tls_meta import TLSMeta
from chains.utils import tls_keylog


TLS_VERSION_12 = 0x0303
CIPHER_SUITE = 0xc02f
CLIENT_RANDOM = b'\x11' * 32
SERVER_RANDOM = b'\x22' * 32
MASTER_SECRET = b'\x33' * 48


def test_tls_meta_adds_decrypted_records_from_keylog():
    key_material = tls_keylog.derive_tls12_key_material(
        MASTER_SECRET,
        CLIENT_RANDOM,
        SERVER_RANDOM,
        CIPHER_SUITE,
    )
    plaintext = b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'
    server_payload = (
        _record(22, _handshake(2, _server_hello_body(SERVER_RANDOM, CIPHER_SUITE))) +
        _record(20, b'\x01') +
        _encrypted_record(
            plaintext,
            key_material['server_write_key'],
            key_material['server_write_iv'],
            sequence=0,
        )
    )
    random_hex = binascii.hexlify(CLIENT_RANDOM).decode('ascii')
    tls_meta = TLSMeta(keylog_entries={
        random_hex: {
            'client_random': CLIENT_RANDOM,
            'CLIENT_RANDOM': MASTER_SECRET,
        },
    })
    tls_meta.input_stream = iter([
        _flow('CTS', _record(22, _handshake(1, _client_hello_body(CLIENT_RANDOM)))),
        _flow('STC', server_payload),
    ])
    tls_meta.output_stream = tls_meta.tls_meta_data()

    output = list(tls_meta.output_stream)

    decrypted = output[1]['tls']['data']['decrypted_records']
    assert len(decrypted) == 1
    assert decrypted[0]['sequence'] == 0
    assert decrypted[0]['plaintext'] == plaintext
    assert output[1]['tls']['data']['cipher_suite'] == 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'


def _flow(direction, payload):
    if direction == 'CTS':
        src, sport, dst, dport = '10.0.0.2', 50505, '93.184.216.34', 443
    else:
        src, sport, dst, dport = '93.184.216.34', 443, '10.0.0.2', 50505
    return {
        'protocol': 'TCP',
        'direction': direction,
        'src': src,
        'sport': sport,
        'dst': dst,
        'dport': dport,
        'payload': payload,
    }


def _encrypted_record(plaintext, key, fixed_iv, sequence):
    explicit_nonce = b'\x44' * 8
    nonce = fixed_iv + explicit_nonce
    aad = struct.pack('!Q B H H', sequence, 23, TLS_VERSION_12, len(plaintext))
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return _record(23, explicit_nonce + ciphertext + tag)


def _record(content_type, fragment):
    return struct.pack('!BHH', content_type, TLS_VERSION_12, len(fragment)) + fragment


def _handshake(message_type, body):
    return struct.pack('!B', message_type) + _uint24(len(body)) + body


def _client_hello_body(client_random):
    cipher_suites = struct.pack('!H', CIPHER_SUITE)
    return (
        struct.pack('!H', TLS_VERSION_12) +
        client_random +
        b'\x00' +
        struct.pack('!H', len(cipher_suites)) +
        cipher_suites +
        b'\x01\x00'
    )


def _server_hello_body(server_random, cipher_suite):
    return (
        struct.pack('!H', TLS_VERSION_12) +
        server_random +
        b'\x00' +
        struct.pack('!H', cipher_suite) +
        b'\x00'
    )


def _uint24(value):
    return struct.pack('!BBB', (value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff)
