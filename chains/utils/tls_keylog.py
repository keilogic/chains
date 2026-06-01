"""TLS key log helpers for decrypting TLS 1.2 AES-GCM records.

This module handles the practical first step for NSS/SSLKEYLOGFILE captures:
parse CLIENT_RANDOM key log entries, derive TLS 1.2 traffic keys, and decrypt
AES-GCM records from a reassembled directional TCP stream.
"""
from __future__ import print_function

import binascii
import hashlib
import hmac
import struct

try:
    from Crypto.Cipher import AES
except ImportError:  # pragma: no cover - exercised only when pycryptodome is missing
    AES = None


CLIENT_RANDOM = 'CLIENT_RANDOM'
TLS_HANDSHAKE = 22
TLS_CHANGE_CIPHER_SPEC = 20
TLS_APPLICATION_DATA = 23

TLS12_AES_GCM_CIPHER_SUITES = {
    0x009c: {
        'name': 'TLS_RSA_WITH_AES_128_GCM_SHA256',
        'key_len': 16,
        'fixed_iv_len': 4,
        'hash': 'sha256',
    },
    0x009d: {
        'name': 'TLS_RSA_WITH_AES_256_GCM_SHA384',
        'key_len': 32,
        'fixed_iv_len': 4,
        'hash': 'sha384',
    },
    0xc02b: {
        'name': 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
        'key_len': 16,
        'fixed_iv_len': 4,
        'hash': 'sha256',
    },
    0xc02c: {
        'name': 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
        'key_len': 32,
        'fixed_iv_len': 4,
        'hash': 'sha384',
    },
    0xc02f: {
        'name': 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
        'key_len': 16,
        'fixed_iv_len': 4,
        'hash': 'sha256',
    },
    0xc030: {
        'name': 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
        'key_len': 32,
        'fixed_iv_len': 4,
        'hash': 'sha384',
    },
}


class TLSKeyLogError(ValueError):
    """Raised when keylog or TLS decryption inputs are unsupported."""


def parse_keylog_lines(lines):
    """Parse NSS SSLKEYLOGFILE lines into a client-random keyed dict.

    Returns:
        dict: ``{client_random_hex: {label: secret_bytes}}``.
    """

    entries = {}
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue

        parts = line.split()
        if len(parts) != 3:
            continue

        label, client_random_hex, secret_hex = parts
        client_random_hex = client_random_hex.lower()
        entries.setdefault(client_random_hex, {})
        entries[client_random_hex][label] = _unhex(secret_hex)
        entries[client_random_hex]['client_random'] = _unhex(client_random_hex)

    return entries


def load_keylog_file(path):
    """Load an NSS SSLKEYLOGFILE from disk."""

    with open(path, 'r') as keylog_file:
        return parse_keylog_lines(keylog_file)


def client_random_hex(client_random):
    """Return the lowercase hexadecimal representation of a client random."""

    return binascii.hexlify(_bytes(client_random)).decode('ascii')


def cipher_suite_name(cipher_suite):
    """Return a readable name for a cipher suite id."""

    spec = TLS12_AES_GCM_CIPHER_SUITES.get(cipher_suite)
    return spec['name'] if spec else '0x%04x' % cipher_suite


def extract_handshake_metadata(stream):
    """Extract ClientHello/ServerHello data from a TLS stream.

    The parser is intentionally conservative. It handles complete handshake
    messages present in the provided directional stream and returns any of:
    ``client_random``, ``server_random``, and ``cipher_suite``.
    """

    metadata = {}
    for record in iter_tls_records(stream):
        if record['content_type'] != TLS_HANDSHAKE:
            continue
        for message in iter_handshake_messages(record['fragment']):
            if message['type'] == 1:
                random_bytes = _client_hello_random(message['body'])
                if random_bytes:
                    metadata['client_random'] = random_bytes
            elif message['type'] == 2:
                server_data = _server_hello_info(message['body'])
                if server_data:
                    metadata.update(server_data)
    return metadata


def handshake_metadata_for_output(metadata):
    """Convert raw handshake metadata to JSON-friendly values."""

    output = {}
    if metadata.get('client_random'):
        output['client_random'] = client_random_hex(metadata['client_random'])
    if metadata.get('server_random'):
        output['server_random'] = client_random_hex(metadata['server_random'])
    if metadata.get('cipher_suite') is not None:
        output['cipher_suite'] = '0x%04x' % metadata['cipher_suite']
        output['cipher_suite_name'] = cipher_suite_name(metadata['cipher_suite'])
    return output


def key_material_from_keylog(keylog_entries, client_random, server_random, cipher_suite):
    """Find the CLIENT_RANDOM secret and derive TLS 1.2 traffic keys."""

    random_hex = client_random_hex(client_random)
    entry = keylog_entries.get(random_hex)
    if not entry or CLIENT_RANDOM not in entry:
        raise TLSKeyLogError('No CLIENT_RANDOM keylog entry for %s' % random_hex)
    return derive_tls12_key_material(entry[CLIENT_RANDOM], client_random, server_random, cipher_suite)


def derive_tls12_key_material(master_secret, client_random, server_random, cipher_suite):
    """Derive TLS 1.2 AES-GCM traffic keys from a master secret."""

    spec = TLS12_AES_GCM_CIPHER_SUITES.get(cipher_suite)
    if not spec:
        raise TLSKeyLogError('Unsupported TLS 1.2 cipher suite: 0x%04x' % cipher_suite)

    key_len = spec['key_len']
    iv_len = spec['fixed_iv_len']
    needed = (2 * key_len) + (2 * iv_len)
    key_block = tls12_prf(
        _bytes(master_secret),
        b'key expansion',
        _bytes(server_random) + _bytes(client_random),
        needed,
        spec['hash'],
    )

    offset = 0
    client_write_key = key_block[offset:offset + key_len]
    offset += key_len
    server_write_key = key_block[offset:offset + key_len]
    offset += key_len
    client_write_iv = key_block[offset:offset + iv_len]
    offset += iv_len
    server_write_iv = key_block[offset:offset + iv_len]

    return {
        'cipher_suite': cipher_suite,
        'cipher_suite_name': spec['name'],
        'client_write_key': client_write_key,
        'server_write_key': server_write_key,
        'client_write_iv': client_write_iv,
        'server_write_iv': server_write_iv,
    }


def tls12_prf(secret, label, seed, size, hash_name='sha256'):
    """TLS 1.2 PRF as defined by RFC 5246."""

    return _p_hash(_bytes(secret), _bytes(label) + _bytes(seed), size, hash_name)


def decrypt_tls12_aes_gcm_records(stream, key_material, direction, encrypted=False, start_sequence=0):
    """Decrypt TLS 1.2 AES-GCM records from one directional stream.

    Args:
        stream (bytes): Reassembled TLS record bytes for one direction.
        key_material (dict): Output from ``derive_tls12_key_material``.
        direction (str): ``client`` for client-to-server records or ``server``
            for server-to-client records.
        encrypted (bool): Set true if the stream starts after ChangeCipherSpec.
        start_sequence (int): Initial encrypted record sequence number.

    Returns:
        list: record dictionaries with plaintext for encrypted records.
    """

    if AES is None:
        raise TLSKeyLogError('pycryptodome is required for AES-GCM TLS decryption')

    direction = direction.lower()
    if direction not in ('client', 'server'):
        raise TLSKeyLogError('direction must be client or server')

    key_name = direction + '_write_key'
    iv_name = direction + '_write_iv'
    write_key = key_material[key_name]
    fixed_iv = key_material[iv_name]

    decrypted_records = []
    sequence = start_sequence
    encrypted_epoch = encrypted

    for record in iter_tls_records(stream):
        output = record.copy()
        output['encrypted'] = False
        output['sequence'] = None
        output['plaintext'] = record['fragment']

        if record['content_type'] == TLS_CHANGE_CIPHER_SPEC:
            encrypted_epoch = True
            sequence = 0
        elif encrypted_epoch and record['content_type'] in (TLS_HANDSHAKE, TLS_APPLICATION_DATA):
            plaintext = decrypt_tls12_aes_gcm_record(
                record['fragment'],
                write_key,
                fixed_iv,
                sequence,
                record['content_type'],
                record['version'],
            )
            output['encrypted'] = True
            output['sequence'] = sequence
            output['plaintext'] = plaintext
            sequence += 1

        decrypted_records.append(output)

    return decrypted_records


def decrypt_tls12_aes_gcm_record(fragment, write_key, fixed_iv, sequence, content_type, version):
    """Decrypt one TLS 1.2 AES-GCM record fragment."""

    fragment = _bytes(fragment)
    if len(fragment) < 24:
        raise TLSKeyLogError('AES-GCM record fragment is too short')

    explicit_nonce = fragment[:8]
    encrypted = fragment[8:]
    ciphertext = encrypted[:-16]
    tag = encrypted[-16:]
    nonce = _bytes(fixed_iv) + explicit_nonce
    aad = struct.pack('!Q B H H', sequence, content_type, version, len(ciphertext))

    cipher = AES.new(_bytes(write_key), AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag)


def iter_tls_records(stream):
    """Yield complete TLS records from a byte stream."""

    stream = _bytes(stream)
    offset = 0
    while offset + 5 <= len(stream):
        content_type = _byte_value(stream[offset])
        version = struct.unpack('!H', stream[offset + 1:offset + 3])[0]
        length = struct.unpack('!H', stream[offset + 3:offset + 5])[0]
        end = offset + 5 + length
        if end > len(stream):
            break
        yield {
            'content_type': content_type,
            'version': version,
            'length': length,
            'fragment': stream[offset + 5:end],
            'offset': offset,
        }
        offset = end


def iter_handshake_messages(fragment):
    """Yield complete handshake messages from a TLS handshake fragment."""

    fragment = _bytes(fragment)
    offset = 0
    while offset + 4 <= len(fragment):
        message_type = _byte_value(fragment[offset])
        length = _read_uint24(fragment[offset + 1:offset + 4])
        end = offset + 4 + length
        if end > len(fragment):
            break
        yield {
            'type': message_type,
            'length': length,
            'body': fragment[offset + 4:end],
        }
        offset = end


def decrypted_records_for_output(records):
    """Convert decrypted records to JSON-friendly metadata."""

    output = []
    for record in records:
        if not record.get('encrypted'):
            continue
        output.append({
            'content_type': record['content_type'],
            'version': '0x%04x' % record['version'],
            'sequence': record['sequence'],
            'plaintext_len': len(record['plaintext']),
            'plaintext': record['plaintext'],
        })
    return output


def _client_hello_random(body):
    if len(body) < 34:
        return None
    return body[2:34]


def _server_hello_info(body):
    if len(body) < 38:
        return None
    server_random = body[2:34]
    session_len = _byte_value(body[34])
    cipher_offset = 35 + session_len
    if cipher_offset + 2 > len(body):
        return None
    return {
        'server_random': server_random,
        'cipher_suite': struct.unpack('!H', body[cipher_offset:cipher_offset + 2])[0],
    }


def _p_hash(secret, seed, size, hash_name):
    digest = getattr(hashlib, hash_name)
    output = b''
    a_value = seed
    while len(output) < size:
        a_value = hmac.new(secret, a_value, digest).digest()
        output += hmac.new(secret, a_value + seed, digest).digest()
    return output[:size]


def _read_uint24(value):
    return (_byte_value(value[0]) << 16) + (_byte_value(value[1]) << 8) + _byte_value(value[2])


def _byte_value(value):
    return value if isinstance(value, int) else ord(value)


def _unhex(value):
    return binascii.unhexlify(_bytes(value))


def _bytes(value):
    if isinstance(value, bytes):
        return value
    return value.encode('ascii')
