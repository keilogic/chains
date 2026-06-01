"""TLSMeta, Pull out TLS meta data from incoming flow data"""
from __future__ import print_function
import dpkt

# Local imports
from chains.links import link
from chains.utils import file_utils, log_utils, tls_keylog
logger = log_utils.get_logger()


class TLSMeta(link.Link):
    """Pull out application meta data from incoming flow data"""

    def __init__(self, keylog_path=None, keylog_entries=None):
        """Initialize TLSMeta Class"""

        # Call super class init
        super(TLSMeta, self).__init__()

        if keylog_entries is not None:
            self.keylog_entries = keylog_entries
        elif keylog_path:
            self.keylog_entries = tls_keylog.load_keylog_file(keylog_path)
        else:
            self.keylog_entries = {}
        self._tls_sessions = {}

        # Set my output
        self.output_stream = self.tls_meta_data()

    def tls_meta_data(self):
        """Pull out the TLS metadata for each flow in the input_stream"""

        # For each flow process the contents
        for flow in self.input_stream:

            # Just TCP for now
            if flow['protocol'] != 'TCP':
                continue

            # Client to Server
            if flow['direction'] == 'CTS':

                # Try to process the payload as a set of TLS records
                try:
                    tls_records, bytes_consumed = dpkt.ssl.tls_multi_factory(flow['payload'])
                    if bytes_consumed != len(flow['payload']):
                        logger.warning('Incomplete TLS record at the end...')

                    # Process the TLS records
                    flow['tls'] = {
                        'type': 'TLS_CTS',
                        'data': {'tls_records': tls_records, 'uri': None, 'headers': None},
                    }
                except (dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError, dpkt.ssl.SSL3Exception):
                    flow['tls'] = None

            # Server to Client
            else:
                try:
                    tls_records, bytes_consumed = dpkt.ssl.tls_multi_factory(flow['payload'])
                    if bytes_consumed != len(flow['payload']):
                        logger.warning('Incomplete TLS record at the end...')

                    # Process the TLS records
                    flow['tls'] = {
                        'type': 'TLS_STC',
                        'data': {'tls_records': tls_records, 'uri': None, 'headers': None},
                    }
                except (dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError, dpkt.ssl.SSL3Exception):
                    flow['tls'] = None

            if flow['tls']:
                self._add_keylog_decryption(flow)

            # All done
            yield flow

    def _add_keylog_decryption(self, flow):
        """Attach TLS keylog metadata and decrypted records when possible."""

        handshake = tls_keylog.extract_handshake_metadata(flow['payload'])
        flow['tls']['data']['handshake'] = tls_keylog.handshake_metadata_for_output(handshake)
        flow['tls']['data']['decrypted_records'] = []

        if not self.keylog_entries:
            return

        session = self._session_for_flow(flow)
        session.update(handshake)
        if not self._session_ready(session):
            return

        direction = 'client' if flow['direction'] == 'CTS' else 'server'
        try:
            key_material = tls_keylog.key_material_from_keylog(
                self.keylog_entries,
                session['client_random'],
                session['server_random'],
                session['cipher_suite'],
            )
            records = tls_keylog.decrypt_tls12_aes_gcm_records(
                flow['payload'],
                key_material,
                direction,
            )
            flow['tls']['data']['decrypted_records'] = tls_keylog.decrypted_records_for_output(records)
            flow['tls']['data']['cipher_suite'] = key_material['cipher_suite_name']
        except tls_keylog.TLSKeyLogError as error:
            logger.warning('TLS keylog decryption skipped: %s', error)

    def _session_for_flow(self, flow):
        """Return the client/server normalized session metadata dict."""

        if flow['direction'] == 'CTS':
            session_id = (flow['src'], flow['sport'], flow['dst'], flow['dport'])
        else:
            session_id = (flow['dst'], flow['dport'], flow['src'], flow['sport'])
        return self._tls_sessions.setdefault(session_id, {})

    @staticmethod
    def _session_ready(session):
        return (
            session.get('client_random') and
            session.get('server_random') and
            session.get('cipher_suite') is not None
        )

    def ssl_handshake_processing(tls_records):
        """Process a set of TLS records for a SSL handshake
           In general the order of messages should be the following:
           ClientHello, ServerHello, ServerKeyExchange, ServerHelloDone,
           ClientKeyExchange, ChangeCipherSpec, Finished, ChangeCipherSpec, Finished.
        """
        pass


def test():
    """Test for TLSMeta class"""

    # Local imports
    from chains.sources import packet_streamer
    from chains.links import packet_meta, reverse_dns, transport_meta, flows

    # Create a PacketStreamer, a PacketMeta, and link them to TLSMeta
    data_path = file_utils.relative_dir(__file__, '../../data/https.pcap')
    streamer = packet_streamer.PacketStreamer(iface_name=data_path, max_packets=10000)
    meta = packet_meta.PacketMeta()
    rdns = reverse_dns.ReverseDNS()
    tmeta = transport_meta.TransportMeta()
    fmeta = flows.Flows()
    tls_meta = TLSMeta()

    # Set up chain
    meta.link(streamer)
    rdns.link(meta)
    tmeta.link(rdns)
    fmeta.link(tmeta)
    tls_meta.link(fmeta)

    # Print out the tags
    for item in tls_meta.output_stream:
        if item['tls']:
            tls_records = item['tls']['data']['tls_records']
            if item['tls']['type'] == 'TLS_CTS':
                print('HTTPS_REQUEST')
                print('\t%s --> %s (%s) tls_records(%d)\n' % (item['src'], item['dst'], item['dst_domain'], len(tls_records)))
            else:
                print('HTTPS_RESPONSE')
                print('\t%s (%s) --> %s tls_records(%d)\n' % (item['src'], item['src_domain'], item['dst'], len(tls_records)))
        else:
            logger.info('Could not find TLS in Flow:')
            flows.print_flow_info(item)


if __name__ == '__main__':
    test()
