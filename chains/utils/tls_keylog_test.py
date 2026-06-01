"""Tests for TLS keylog parsing and TLS 1.2 AES-GCM record decryption."""
import binascii
import struct

from Crypto.Cipher import AES

from chains.utils import tls_keylog


TLS_VERSION_12 = 0x0303
CIPHER_SUITE = 0xc02f
CLIENT_RANDOM = b'\x01' * 32
SERVER_RANDOM = b'\x02' * 32
MASTER_SECRET = b'\x03' * 48


def test_parse_keylog_lines():
    random_hex = binascii.hexlify(CLIENT_RANDOM).decode('ascii')
    secret_hex = binascii.hexlify(MASTER_SECRET).decode('ascii')

    entries = tls_keylog.parse_keylog_lines([
        '# ignored',
        'CLIENT_RANDOM %s %s' % (random_hex, secret_hex),
    ])

    assert entries[random_hex]['client_random'] == CLIENT_RANDOM
    assert entries[random_hex]['CLIENT_RANDOM'] == MASTER_SECRET


def test_extract_handshake_metadata():
    client_record = _record(22, _handshake(1, _client_hello_body(CLIENT_RANDOM)))
    server_record = _record(22, _handshake(2, _server_hello_body(SERVER_RANDOM, CIPHER_SUITE)))

    client_meta = tls_keylog.extract_handshake_metadata(client_record)
    server_meta = tls_keylog.extract_handshake_metadata(server_record)

    assert client_meta['client_random'] == CLIENT_RANDOM
    assert server_meta['server_random'] == SERVER_RANDOM
    assert server_meta['cipher_suite'] == CIPHER_SUITE


def test_decrypt_tls12_aes_gcm_records_after_change_cipher_spec():
    key_material = tls_keylog.derive_tls12_key_material(
        MASTER_SECRET,
        CLIENT_RANDOM,
        SERVER_RANDOM,
        CIPHER_SUITE,
    )
    plaintext = b'GET / HTTP/1.1\r\nHost: example.test\r\n\r\n'
    app_record = _encrypted_record(
        plaintext,
        key_material['client_write_key'],
        key_material['client_write_iv'],
        sequence=0,
    )
    stream = _record(20, b'\x01') + app_record

    records = tls_keylog.decrypt_tls12_aes_gcm_records(stream, key_material, 'client')

    encrypted = [record for record in records if record['encrypted']]
    assert len(encrypted) == 1
    assert encrypted[0]['sequence'] == 0
    assert encrypted[0]['plaintext'] == plaintext


def test_key_material_from_keylog_decrypts_record():
    random_hex = binascii.hexlify(CLIENT_RANDOM).decode('ascii')
    keylog_entries = {
        random_hex: {
            'client_random': CLIENT_RANDOM,
            'CLIENT_RANDOM': MASTER_SECRET,
        },
    }
    expected = tls_keylog.derive_tls12_key_material(
        MASTER_SECRET,
        CLIENT_RANDOM,
        SERVER_RANDOM,
        CIPHER_SUITE,
    )

    actual = tls_keylog.key_material_from_keylog(
        keylog_entries,
        CLIENT_RANDOM,
        SERVER_RANDOM,
        CIPHER_SUITE,
    )

    assert actual['client_write_key'] == expected['client_write_key']
    assert actual['server_write_key'] == expected['server_write_key']
    assert actual['client_write_iv'] == expected['client_write_iv']
    assert actual['server_write_iv'] == expected['server_write_iv']


def _encrypted_record(plaintext, key, fixed_iv, sequence):
    explicit_nonce = b'\x04' * 8
    nonce = fixed_iv + explicit_nonce
    aad = struct.pack('!Q B H H', sequence, 23, TLS_VERSION_12, len(plaintext))
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return _record(23, explicit_nonce + ciphertext + tag)


def _record(content_type, fragment):
    return struct.pack('!BHH', content_type, TLS_VERSION_12, len(fragment)) + fragment


def _handshake(message_type, body):
    return (
        struct.pack('!B', message_type) +
        _uint24(len(body)) +
        body
    )


def _client_hello_body(client_random):
    session_id = b''
    cipher_suites = struct.pack('!H', CIPHER_SUITE)
    return (
        struct.pack('!H', TLS_VERSION_12) +
        client_random +
        struct.pack('!B', len(session_id)) +
        session_id +
        struct.pack('!H', len(cipher_suites)) +
        cipher_suites +
        b'\x01\x00'
    )


def _server_hello_body(server_random, cipher_suite):
    session_id = b''
    return (
        struct.pack('!H', TLS_VERSION_12) +
        server_random +
        struct.pack('!B', len(session_id)) +
        session_id +
        struct.pack('!H', cipher_suite) +
        b'\x00'
    )


def _uint24(value):
    return struct.pack('!BBB', (value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff)
