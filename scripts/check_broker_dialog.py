"""Focused encrypted broker dialog/MFA checks; synthetic localhost only.

--serve leaves one synthetic broker available for observing the native UI. It
never forwards a request. No real credentials are needed or recorded.
"""
import argparse
import base64
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--binary', type=Path, default=root / 'rust/target/release/pcoip-rs')
parser.add_argument('--report', type=Path, default=root / 'work/local-macos/broker-dialog-check.json')
parser.add_argument('--serve', action='store_true')
allocation_modes = ['allocation-password-retry', 'allocation-stale', 'allocation-cancel', 'allocation-wrong-domain', 'allocation-plain']
parser.add_argument('--scenario', choices=['retry', 'initial', 'bad-tag', 'wrong-button', 'cancel-dialog', 'bye-timeout', 'closed-before-bye', 'cookie-reconnect', 'disclaimer-accept', 'disclaimer-decline'] + allocation_modes, help='Run only one focused scenario')
parser.add_argument('--cleanup-checks', action='store_true', help='Run only focused MFA/cleanup transition scenarios')
parser.add_argument('--allocation-checks', action='store_true', help='Run only desktop password allocation transitions')
parser.add_argument('--tls-version', choices=['1.2', '1.3'], help='Bound local peer to this TLS version')
parser.add_argument('--native-reset-probe', action='store_true', help='Research-only installed wolfSSL reset path; localhost only')
args = parser.parse_args()
state = {'requests': [], 'errors': [], 'aes': None, 'ivs': set(), 'dialogs': 0, 'mode': 'retry'}
checks = []
handshakes = []
handshake_profiles = {}
with tempfile.TemporaryDirectory(prefix='pcoip-dialog-') as directory:
    work = Path(directory)
    cert, key = work / 'cert.pem', work / 'key.pem'
    config = work / 'openssl.cnf'
    config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=extensions\nprompt=no\n[dn]\nCN=127.0.0.1\n[extensions]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-config', str(config), '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
    private = serialization.load_pem_private_key(key.read_bytes(), None)
    agent_cert, agent_key = work / 'agent.pem', work / 'agent.key'
    if args.allocation_checks or args.scenario in allocation_modes:
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-config', str(config), '-keyout', str(agent_key), '-out', str(agent_cert)], check=True, capture_output=True)
        agent_private = serialization.load_pem_private_key(agent_key.read_bytes(), None)
    def challenge(retry=False):
        error = '<error-text>Try another code.</error-text>' if retry else ''
        return ('<next-authentication><authentication-methods><method>AUTHENTICATE_VIA_DIALOG</method></authentication-methods>'
                '<dialog-parameters><prompt>Enter your password followed by your 2FA code.</prompt>' + error +
                '<fields><field type="read-only-text"><id>account</id><label>Account</label><text>alice</text></field>'
                '<field type="text"><id>combined</id><label>Password + 2FA code</label><text hidden="true" do-not-log="true"></text></field></fields>'
                '<buttons><button is-default="true"><id>verify</id><label>Verify</label></button>'
                '<button><id>back</id><label>Back</label></button></buttons></dialog-parameters></next-authentication>')
    def encrypted(fragment, corrupt=False):
        iv = os.urandom(16)
        packed = iv + AESGCM(state['aes']).encrypt(iv, fragment.encode(), None)
        if corrupt:
            packed = packed[:-1] + bytes([packed[-1] ^ 1])
        return '<authentication-blob>' + base64.b64encode(packed).decode() + '</authentication-blob>'
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, *_):
            pass
        def do_POST(self):
            try:
                if self.path == '/native-tls-probe':
                    self.rfile.read(int(self.headers['Content-Length']))
                    self.send_response(200)
                    self.send_header('Content-Length', '2')
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    self.wfile.write(b'OK')
                    self.close_connection = True
                    return
                assert self.path == '/pcoip-broker/xml'
                assert self.headers.get('Connection') == 'Keep-Alive'
                expected_headers = ['Host', 'Client-Log-Id', 'Accept', 'Content-Type']
                log_id=self.headers.get('Client-Log-Id')
                assert len(log_id)==36 and log_id[14]=='1' and log_id[19] in '89ab' and log_id[-12:]=='000000000000'
                if self.headers.get('Cookie') is not None: expected_headers.append('Cookie')
                expected_headers += ['User-Agent', 'Content-Length', 'Connection', 'Cache-Control']
                assert list(self.headers.keys()) == expected_headers, 'native HTTP header order/case differ'
                assert self.connection.cipher()[0] in ['TLS_AES_256_GCM_SHA384', 'ECDHE-RSA-AES256-GCM-SHA384']
                request_bytes = self.rfile.read(int(self.headers['Content-Length']))
                command = list(ET.fromstring(request_bytes))[0]
                method = command.get('method')
                if command.tag=='hello': state['log_id']=log_id
                else: assert state['log_id']==log_id
                state['requests'].append(command.tag if method is None else method)
                if command.tag == 'hello':
                    assert command.findtext('client-info/product-name') == 'HP Anyware PCoIP Client'
                    assert command.findtext('client-info/product-version') == '26.05.4'
                    assert command.findtext('client-info/platform').endswith(' arm64')
                    assert ' darwin ' in command.findtext('client-info/platform')
                    assert command.findtext('client-info/serial-number') == '00:00:00:00:00:00'
                    assert command.findtext('client-info/pcoip-unique-id') == command.findtext('client-info/serial-number')
                    assert command.findtext('client-info/device-name') == command.findtext('client-info/hostname')
                    assert command.findtext('server-address/ip-address') == '127.0.0.1'
                    if args.serve:
                        state.update(aes=None, ivs=set(), dialogs=0)
                    auth = challenge() if state['mode'] == 'initial' else '<next-authentication><authentication-methods><method>AUTHENTICATE_VIA_PASSWORD</method></authentication-methods></next-authentication>'
                    body = '<hello-resp>' + auth + '<session-certificate><certificate-list><certificate>' + escape(cert.read_text()) + '</certificate></certificate-list></session-certificate></hello-resp>'
                else:
                    assert self.headers.get('Cookie') == state.get('expected_cookie', 'session=dialog-fixture')
                    if command.tag == 'authenticate' and method == 'disclaimer':
                        assert state['mode'] in ['disclaimer-accept','disclaimer-decline']
                        choice = 'DISCLAIMER_ACCEPTED' if state['mode']=='disclaimer-accept' else 'DISCLAIMER_REJECTED'
                        assert [node.tag for node in command] == ['accept'] and command.findtext('accept') == choice
                        expected = '<authenticate method="disclaimer">\r\n<accept>'+choice+'</accept>\r\n</authenticate>\r\n'
                        assert expected.encode() in request_bytes
                        # Deliberately return success even for rejection. The
                        # client must preserve the user's decline and close.
                        body = '<authenticate-resp method="disclaimer"><result><result-id>AUTH_SUCCESSFUL_AND_COMPLETE</result-id></result></authenticate-resp>'
                    elif command.tag == 'authenticate':
                        aes = private.decrypt(base64.b64decode(command.findtext('session-encryption-key')), padding.PKCS1v15())
                        assert len(aes) == 32
                        if state['aes'] is not None:
                            assert aes == state['aes'], 'AES key changed during MFA'
                        state['aes'] = aes
                        packed = base64.b64decode(command.findtext('authentication-blob'))
                        assert packed[:16] not in state['ivs'], 'reused encryption IV'
                        state['ivs'].add(packed[:16])
                        plaintext = AESGCM(aes).decrypt(packed[:16], packed[16:], None)
                        if method == 'password':
                            assert command.findtext('username') == 'alice'
                            assert command.findtext('domain') == 'EXAMPLE'
                            assert ET.fromstring(plaintext).text == 'fixture-password<&'
                            body = '<authenticate-resp method="password"><result><result-id>AUTH_SUCCESSFUL_AND_INCOMPLETE</result-id></result>' + encrypted(challenge(), state['mode'] == 'bad-tag') + '</authenticate-resp>'
                        else:
                            assert method == 'dialog'
                            fragment = ET.fromstring(b'<fragment>' + plaintext + b'</fragment>')
                            fields = fragment.findall('fields/field')
                            assert [f.findtext('id') for f in fields] == ['account', 'combined']
                            assert fields[0].findtext('text') == 'alice'
                            assert all(f.find('text').get('do-not-log') == 'true' for f in fields)
                            assert fields[1].findtext('text') == 'fixture-password<&123456'
                            assert fragment.findtext('button-id') == 'verify'
                            state['dialogs'] += 1
                            if state['mode'] == 'retry' and state['dialogs'] == 1:
                                body = '<authenticate-resp method="dialog"><result><result-id>AUTH_FAILED_DIALOG_INVALID_USER_ENTRY</result-id></result>' + encrypted(challenge(True)) + '</authenticate-resp>'
                            elif state['mode'] in ['disclaimer-accept','disclaimer-decline']:
                                notice = '<next-authentication><authentication-methods><method>AUTHENTICATE_VIA_DISCLAIMER</method></authentication-methods><disclaimer>Fixture notice &amp; details. This is a synthetic nonbinding fixture.</disclaimer></next-authentication>'
                                body = '<authenticate-resp method="dialog"><result><result-id>AUTH_SUCCESSFUL_AND_INCOMPLETE</result-id></result>'+encrypted(notice)+'</authenticate-resp>'
                            else:
                                body = '<authenticate-resp method="dialog"><result><result-id>AUTH_SUCCESSFUL_AND_COMPLETE</result-id></result></authenticate-resp>'
                    elif command.tag == 'get-resource-list':
                        assert state['dialogs'] >= (2 if state['mode'] == 'retry' else 1)
                        body = '<get-resource-list-resp><result><result-id>LIST_SUCCESSFUL</result-id></result>' + encrypted('<resource><resource-name>Fixture desktop</resource-name><resource-id>fixture-1</resource-id><resource-type>DESKTOP</resource-type><protocols><protocol>PCOIP</protocol></protocols></resource>') + '</get-resource-list-resp>'
                    elif command.tag == 'allocate-resource':
                        state['allocations'] += 1
                        auth = command.find('authenticate-session-resp')
                        metadata = ET.tostring(command.find('client-info'))
                        if state['allocations'] == 1:
                            assert command.findtext('resource-id') == 'fixture-1' and auth is None
                            state['allocation_metadata'] = metadata
                            encryption = ' encrypt="false"' if state['mode'] == 'allocation-plain' else ''
                            body = ('<allocate-resource-resp><result><result-id>ALLOC_PENDING_AUTHENTICATION</result-id></result>'
                                    '<authenticate-session method="password"' + encryption + '><domains><domain>EXAMPLE</domain></domains></authenticate-session>'
                                    '<session-certificate><certificate-list><certificate>' + escape(agent_cert.read_text()) +
                                    '</certificate></certificate-list></session-certificate></allocate-resource-resp>')
                        elif auth is not None:
                            assert command.find('resource-id') is None, 'native pending auth omits resource-id'
                            assert metadata == state['allocation_metadata'], 'allocation metadata changed'
                            assert auth.get('method') == 'password'
                            assert auth.findtext('username') == 'desktop-alice' and auth.findtext('domain') == 'EXAMPLE'
                            if state['mode'] == 'allocation-plain':
                                assert [child.tag for child in auth] == ['username', 'password', 'domain']
                                assert auth.findtext('password') == 'fixture-desktop-password<&'
                            else:
                                assert [child.tag for child in auth] == ['username', 'authentication-blob', 'session-encryption-key', 'domain']
                                aes = agent_private.decrypt(base64.b64decode(auth.findtext('session-encryption-key')), padding.PKCS1v15())
                                assert aes == state['aes'], 'desktop allocation changed retained DEK'
                                packed = base64.b64decode(auth.findtext('authentication-blob'))
                                assert packed[:16] not in state['ivs'], 'allocation reused IV'
                                state['ivs'].add(packed[:16])
                                plaintext = AESGCM(aes).decrypt(packed[:16], packed[16:], None)
                                assert plaintext == b'<password>fixture-desktop-password&lt;&amp;</password>\r\n'
                            if state['mode'] == 'allocation-password-retry' and state['allocations'] == 2:
                                # The next challenge omits its certificate: keep the agent key.
                                body = '<allocate-resource-resp><result><result-id>ALLOC_PENDING_AUTHENTICATION</result-id></result>' + encrypted('<authenticate-session method="password"><domains><domain>EXAMPLE</domain></domains></authenticate-session>') + '</allocate-resource-resp>'
                            else:
                                body = '<allocate-resource-resp><result><result-id>ALLOC_PENDING_TRY_AGAIN</result-id></result></allocate-resource-resp>'
                        else:
                            assert command.findtext('resource-id') == 'fixture-1'
                            assert metadata == state['allocation_metadata']
                            # Deliberate stop: this fixture covers allocation, not desktop TLS.
                            body = '<allocate-resource-resp><result><result-id>ALLOC_FAILED_NO_LICENSE</result-id></result></allocate-resource-resp>'
                    elif command.tag == 'bye':
                        assert len(command) == 0 and command.text is None
                        if state['mode'] == 'bye-timeout':
                            time.sleep(2.5)
                            self.close_connection = True
                            return
                        body = '<bye-resp/>'
                    else:
                        raise AssertionError('unexpected request')
                payload = ('<pcoip-client version="2.2">' + body + '</pcoip-client>').encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(payload)))
                if (state['mode'] == 'closed-before-bye' and command.tag == 'get-resource-list') or (state['mode']=='cookie-reconnect' and command.tag=='hello'):
                    self.send_header('Connection', 'close')
                    self.close_connection = True
                if command.tag == 'hello':
                    if state['mode']=='cookie-reconnect':
                        self.send_header('Set-Cookie', 'session=dialog-fixture; Domain=unrelated.invalid; Path=/elsewhere; Expires=Thu, 01 Jan 1970 00:00:00 GMT')
                        self.send_header('Set-Cookie', 'z=last; Path=/')
                        self.send_header('Set-Cookie', 'a=before; Path=/')
                        self.send_header('Set-Cookie', 'a=after; Path=/')
                        self.send_header('Set-Cookie', 'a0=prefix; Path=/')
                        self.send_header('Set-Cookie', 'bare=ignored')
                        state['expected_cookie']='a=after; a0=prefix; session=dialog-fixture; z=last'
                    else: self.send_header('Set-Cookie', 'session=dialog-fixture; Secure; HttpOnly; Path=/')
                elif state['mode']=='cookie-reconnect' and command.tag=='authenticate' and method=='password':
                    self.send_header('Set-Cookie', 'a=; Max-Age=0; Path=/')
                    state['expected_cookie']='a=; a0=prefix; session=dialog-fixture; z=last'
                self.end_headers()
                self.wfile.write(payload)
            except Exception:
                state['errors'].append('synthetic broker assertion failed')
                self.send_error(500)
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    if args.tls_version:
        context.minimum_version = context.maximum_version = getattr(ssl.TLSVersion, 'TLSv' + args.tls_version.replace('.', '_'))
    def observe_handshake(connection, direction, version, content_type, message_type, data):
        if direction=='read':
            profile = handshake_profiles.setdefault(connection, {'client_records':[], 'client_messages':[], 'finished':False})
            # Only framing metadata through the client's Finished. No handshake
            # bodies, secrets, randoms or encrypted application data are saved.
            if int(content_type)==256 and not profile['finished'] and len(data)==5:
                profile['client_records'].append({'type':data[0], 'version':int.from_bytes(data[1:3], 'big'), 'bytes':int.from_bytes(data[3:5], 'big')})
            elif int(content_type)==22 and not profile['finished']:
                profile['client_messages'].append({'type':int(message_type), 'bytes':len(data)})
                if int(message_type)==20: profile['finished']=True
        if direction=='read' and int(content_type)==22 and int(message_type)==1:
            # ClientHello session ID bytes may be sensitive; retain only lengths
            # and extension types, never randomness, key shares or session IDs.
            cursor=4+2+32
            sid_length=data[cursor];cursor+=1+sid_length
            suites=int.from_bytes(data[cursor:cursor+2], 'big');cursor+=2+suites
            compression=data[cursor];cursor+=1+compression
            extensions=[]
            if cursor+2<=len(data):
                end=cursor+2+int.from_bytes(data[cursor:cursor+2], 'big');cursor+=2
                while cursor+4<=end:
                    kind=int.from_bytes(data[cursor:cursor+2], 'big');length=int.from_bytes(data[cursor+2:cursor+4], 'big')
                    extensions.append(kind);cursor+=4+length
            handshakes.append({'session_id_length':sid_length,'extensions':extensions})
    context._msg_callback = observe_handshake
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    address = f'https://127.0.0.1:{server.server_port}'
    native_probe = None
    if args.native_reset_probe:
        from native_tls_reset_probe import probe
        native_probe = probe(server.server_port, cert)
        native_probe['clienthellos'] = handshakes[:]
        native_probe['handshake_profiles'] = list(handshake_profiles.values())
        handshakes.clear()
        handshake_profiles.clear()
    if args.serve:
        print(json.dumps({'server': address, 'ca': str(cert), 'username': 'alice', 'domain': 'EXAMPLE'}), flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
    else:
        for mode in ([args.scenario] if args.scenario else allocation_modes if args.allocation_checks else ['retry', 'cancel-dialog', 'bye-timeout', 'closed-before-bye'] if args.cleanup_checks else ['retry', 'initial', 'bad-tag', 'wrong-button']):
            state.update(requests=[], errors=[], aes=None, ivs=set(), dialogs=0, allocations=0, mode=mode)
            state.pop('expected_cookie', None)
            login = {'server': address, 'username': 'alice', 'domain': 'EXAMPLE', 'password': 'fixture-password<&', 'ca': str(cert), 'hostname': 'Fixture', 'device_id': 'synthetic-device'}
            reply = lambda n: {'challenge_id': n, 'button_id': 'unexpected' if mode == 'wrong-button' else 'verify', 'fields': [{'id': 'combined', 'text': 'fixture-password<&123456'}]}
            lines = [login, reply(1)] + ([reply(2)] if mode == 'retry' else [])
            if mode in ['disclaimer-accept','disclaimer-decline']:
                lines += [{'challenge_id':2, 'button_id':'accept' if mode=='disclaimer-accept' else 'decline', 'fields':[]}]
            if mode == 'cancel-dialog': lines = [login]
            if mode in allocation_modes:
                desktop_reply = lambda n: {'challenge_id': n, 'button_id': 'connect', 'fields': [
                    {'id':'username', 'text':'desktop-alice'}, {'id':'domain', 'text':'OTHER' if mode == 'allocation-wrong-domain' else 'EXAMPLE'},
                    {'id':'password', 'text':'fixture-desktop-password<&'}]}
                lines += [{'resource_id':'fixture-1'}]
                if mode != 'allocation-cancel': lines += [desktop_reply(1 if mode == 'allocation-stale' else 2)]
                if mode == 'allocation-password-retry': lines += [desktop_reply(3)]
            started = time.monotonic()
            if mode in allocation_modes:
                # A real frontend holds the pipe open during allocation. EOF
                # now cancels readiness polling rather than meaning "no more
                # fixture messages". Close only at the intentional cancel prompt.
                process = subprocess.Popen([str(args.binary), 'gui-session'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=dict(os.environ, PCOIP_LOG_DIR=str(Path(directory) / 'logs')))
                process.stdin.write(''.join(json.dumps(v) + '\n' for v in lines)); process.stdin.flush()
                stdout, stderr = [], []
                def collect():
                    for line in process.stdout:
                        stdout.append(line)
                        event = json.loads(line)
                        if mode == 'allocation-cancel' and event.get('event') == 'authentication_challenge' and event.get('challenge_id') == 2:
                            process.stdin.close()
                output_thread = threading.Thread(target=collect, daemon=True); output_thread.start()
                error_thread = threading.Thread(target=lambda: stderr.append(process.stderr.read()), daemon=True); error_thread.start()
                try: process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(); raise
                finally: process.stdin.close()
                output_thread.join(2); error_thread.join(2)
                result = subprocess.CompletedProcess(process.args, process.returncode, ''.join(stdout), ''.join(stderr))
            else:
                result = subprocess.run([str(args.binary), 'gui-session'], input=''.join(json.dumps(v) + '\n' for v in lines), text=True, capture_output=True, timeout=20, env=dict(os.environ, PCOIP_LOG_DIR=str(Path(directory) / 'logs')))
            assert not state['errors'], 'synthetic broker assertions failed'
            assert result.returncode == 0
            events = [json.loads(line) for line in result.stdout.splitlines()]
            assert all(secret not in result.stdout + result.stderr for secret in ['fixture-password', 'fixture-desktop-password', '123456'])
            elapsed = time.monotonic() - started
            if mode in allocation_modes:
                base = ['hello', 'password', 'dialog', 'get-resource-list', 'allocate-resource']
                desktop_challenges = [event for event in events if event['event']=='authentication_challenge' and event['challenge_id'] >= 2]
                assert desktop_challenges and desktop_challenges[0]['fields'][2]['hidden'] and desktop_challenges[0]['fields'][2]['value'] == ''
                if mode in ['allocation-password-retry', 'allocation-plain']:
                    assert state['requests'] == base + ['allocate-resource'] * (3 if mode == 'allocation-password-retry' else 2) + ['bye']
                    assert events[-1]['event']=='error' and events[-1]['message']=='The broker reported ALLOC_FAILED_NO_LICENSE.'
                    if mode == 'allocation-password-retry':
                        assert [event['challenge_id'] for event in desktop_challenges] == [2, 3]
                    checks.append(mode + ': native desktop password envelope and credential-free readiness polling passed')
                else:
                    assert state['requests'] == base + ['bye'], 'invalid/cancelled dialog sent credentials'
                    if mode == 'allocation-cancel': assert not any(event['event']=='error' for event in events)
                    else: assert events[-1]['event']=='error'
                    checks.append(mode + ': stopped before desktop credential submission and cleaned up broker')
            elif mode in ['disclaimer-accept','disclaimer-decline']:
                notices = [e for e in events if e.get('kind') == 'disclaimer']
                assert len(notices)==1 and notices[0]['challenge_id']==2 and notices[0]['fields']==[]
                assert notices[0]['prompt']=='Fixture notice & details. This is a synthetic nonbinding fixture.'
                assert notices[0]['buttons']==[{'id':'accept','label':'Accept','is_default':False},{'id':'decline','label':'Decline','is_default':True}]
                if mode == 'disclaimer-accept':
                    assert state['requests']==['hello','password','dialog','disclaimer','get-resource-list','bye']
                    assert events[-1]['event']=='desktops'
                else:
                    assert state['requests']==['hello','password','dialog','disclaimer','bye']
                    assert events[-1]['event']=='error' and events[-1]['message']=='server notice declined'
                    assert not any(e['event']=='desktops' for e in events)
                checks.append(mode + ': encrypted pending notice, explicit bound choice, native plaintext choice bytes, discovery gate and cleanup passed')
            elif mode in ['retry', 'initial', 'bye-timeout', 'closed-before-bye', 'cookie-reconnect']:
                assert events[-1]['event'] == 'desktops'
                assert events[-1]['items'][0]['id'] == 'fixture-1'
                expected = (['hello', 'password', 'dialog', 'dialog', 'get-resource-list'] if mode == 'retry' else ['hello', 'dialog', 'get-resource-list'] if mode == 'initial' else ['hello', 'password', 'dialog', 'get-resource-list'])
                if mode != 'closed-before-bye': expected += ['bye']
                assert state['requests'] == expected
                challenges = [e for e in events if e['event'] == 'authentication_challenge']
                assert len(challenges) == (2 if mode == 'retry' else 1)
                assert challenges[0]['fields'][1]['hidden'] and challenges[0]['fields'][1]['value'] == ''
                if mode == 'retry':
                    assert challenges[1]['error_text'] == 'Try another code.'
                checks.append(mode + ': encrypted dialog, retained cookie/AES key, fresh IVs and completion gate passed')
                if mode == 'bye-timeout':
                    assert 1.8 <= elapsed < 4, 'cleanup timeout must not stall normal exit'
                    checks.append('Unacknowledged bye exits within bounded cleanup deadline')
                if mode == 'closed-before-bye': checks.append('Closed broker connection is not reopened for cleanup')
                if mode == 'cookie-reconnect':
                    assert len(handshakes)==2, 'hello close must reconnect exactly once'
                    assert all(41 not in item['extensions'] for item in handshakes), 'unexpected TLS PSK resumption offer'
                    checks.append('Native cookie replacement/order/empty value and ignored scope/expiry; cookies and log ID retained across fresh TLS reconnect')
                    if native_probe is not None:
                        assert len(native_probe['clienthellos'])==2 and not any(native_probe['session_reused'])
                        assert native_probe['clienthellos']==handshakes, 'native/backend reset ClientHello metadata differs'
                        assert native_probe['handshake_profiles']==list(handshake_profiles.values()), 'native/backend handshake framing differs'
                        checks.append('Installed wolfSSL and backend fresh-object reconnect greeting metadata agree; no native session restore observed in this bounded path')
                        checks.append('Client TLS record framing and handshake message types/lengths through Finished match installed library for the synthetic peer')
            elif mode == 'cancel-dialog':
                assert state['requests'] == ['hello', 'password', 'bye']
                assert any(e['event'] == 'authentication_challenge' for e in events)
                assert not any(e['event'] in ['desktops', 'error'] for e in events)
                checks.append('Cancelled pending MFA sends bye without resource discovery')
            else:
                assert events[-1]['event'] == 'error'
                assert state['requests'] == ['hello', 'password', 'bye']
                assert not any(e['event'] == 'desktops' for e in events)
                checks.append(mode + ': rejected before desktop discovery')
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps({'checks': checks, 'tls_version':args.tls_version, 'reset_clienthellos':handshakes if args.scenario=='cookie-reconnect' else [], 'handshake_profiles':list(handshake_profiles.values()), 'native_reset_probe':native_probe, 'profile_checks': ['Native product/version, platform shape, loopback serial and resolved address', 'HTTP keep-alive and AES-256 broker TLS selection'], 'scope': 'Synthetic localhost HTTPS only; native wolfSSL reset probe is a bounded library observation, not execution of the complete official broker/client. Production and full TLS parity remain unverified.'}, indent=2) + '\n')
        print('\n'.join(checks))
    server.shutdown()
    server.server_close()
    thread.join()
