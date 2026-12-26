"""Focused final-backend IP certificate checks against synthetic loopback TLS."""
import argparse
import http.server
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--accepted-only', action='store_true', help='Recheck only IPv4/IPv6 successful flows and native Host framing')
    parser.add_argument('--expanded-ipv6', action='store_true', help='One valid IPv6 flow retaining the original expanded spelling')
    args = parser.parse_args()
    results = []
    cases = [
        ('IPv4 IP SAN with unrelated CN', '127.0.0.1', 'fixture.invalid', 'IP:127.0.0.1', True),
        ('IPv4 wrong IP SAN with matching CN', '127.0.0.1', '127.0.0.1', 'IP:127.0.0.2', False),
        ('IPv4 numeric DNS SAN with matching CN', '127.0.0.1', '127.0.0.1', 'DNS:127.0.0.1', False),
        ('IPv6 IP SAN with unrelated CN', '::1', 'fixture.invalid', 'IP:0:0:0:0:0:0:0:1', True),
        ('IPv6 wrong IP SAN with matching CN', '::1', '::1', 'IP:0:0:0:0:0:0:0:2', False),
    ]
    if args.accepted_only:
        cases = [case for case in cases if case[-1]]
    if args.expanded_ipv6:
        cases = [case for case in cases if case[1]=='::1' and case[-1]]
    with tempfile.TemporaryDirectory(prefix='pcoip-ip-identity-') as temporary:
        work = Path(temporary)
        for index, (label, address, common_name, san, expected) in enumerate(cases):
            cert, key, report = [work / f'{index}.{suffix}' for suffix in ['pem', 'key', 'json']]
            subprocess.run([
                'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                '-days', '1', '-subj', f'/CN={common_name}', '-keyout', str(key),
                '-out', str(cert), '-addext', f'subjectAltName={san}',
                '-addext', 'basicConstraints=critical,CA:FALSE',
                '-addext', 'extendedKeyUsage=serverAuth',
            ], check=True, capture_output=True)
            requests = []
            hosts = []
            server_names = []
            xml_names = []
            input_host = '0000:0000:0000:0000:0000:0000:0000:0001' if args.expanded_ipv6 else address

            class Handler(http.server.BaseHTTPRequestHandler):
                def log_message(self, *_):
                    pass

                def do_POST(self):
                    requests.append(self.path)
                    hosts.append(self.headers.get('Host'))
                    message = ET.fromstring(self.rfile.read(int(self.headers['Content-Length'])))
                    xml_names.append(message.findtext('hello/server-address/hostname'))
                    body = (b'<pcoip-client version="2.2"><hello-resp>'
                            b'<next-authentication><authentication-methods>'
                            b'<method>AUTHENTICATE_VIA_PASSWORD</method>'
                            b'</authentication-methods></next-authentication>'
                            b'</hello-resp></pcoip-client>')
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(body)))
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    self.wfile.write(body)

            class Server(http.server.HTTPServer):
                address_family = socket.AF_INET6 if ':' in address else socket.AF_INET

            server = Server((address, 0), Handler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            context.set_servername_callback(lambda connection, name, context: server_names.append(name))
            server.socket = context.wrap_socket(server.socket, server_side=True)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            authority = f'[{input_host}]' if ':' in input_host else input_host
            try:
                completed = subprocess.run([
                    str(args.binary.resolve()), 'hello', '--server',
                    f'https://{authority}:{server.server_port}', '--ca', str(cert),
                    '--report', str(report),
                ], capture_output=True, timeout=15)
                succeeded = completed.returncode == 0
                assert succeeded == expected, f'{label}: unexpected result; {completed.stderr.decode(errors="replace")[:256]}'
                assert len(requests) == (1 if expected else 0), f'{label}: unexpected application data'
                if expected:
                    assert hosts == [input_host], f'{label}: native Host must retain spelling and omit port/brackets'
                    assert server_names == [None], f'{label}: native numeric-IP broker must omit TLS SNI'
                    assert xml_names == [input_host], f'{label}: hello XML must retain native server hostname spelling'
                observed = json.loads(report.read_text())
                if not expected:
                    assert observed['stage'] == 'configure-transport', f'{label}: rejection must precede broker XML'
                results.append({'case': label, 'passed': True, 'authenticated': succeeded,
                                'application_requests': len(requests), 'native_host_matches': hosts == [input_host] if expected else None,
                                'sni': server_names, 'xml_hostname_matches': xml_names == [input_host] if expected else None})
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=2)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps({'checks': results, 'scope': 'Synthetic loopback only; no credentials or production contacts'}, indent=2) + '\n')
    print(f'{len(results)} focused broker IP certificate cases passed')


if __name__ == '__main__':
    main()
