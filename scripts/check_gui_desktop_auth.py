"""One synthetic private-pipe login through desktop encrypted UDP activation.

Reuses the protocol constructions from check_broker_dialog.py and
check_desktop_session.py without executing their scenario suites. Loopback only.
Optional video mode carries the existing synthetic H.264 fixture through the
encrypted data plane and native decoder/window, with KMP activation. An external
UI operator can exercise keyboard/mouse; no input injection API is added.
"""
import argparse, base64, hashlib, http.server, json, os, socket, ssl, struct
import subprocess, tempfile, threading, time, traceback
from pathlib import Path
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--binary', type=Path, default=root / 'rust/target/release/pcoip-rs')
parser.add_argument('--report', type=Path, default=root / 'work/local-macos/gui-desktop-auth-check.json')
parser.add_argument('--video', action='store_true')
parser.add_argument('--interactive', action='store_true', help='wait for a native-window A press/release and pointer record; implies --video')
parser.add_argument('--cancel-after-video', action='store_true', help='close the frontend pipe after video, observing orderly desktop/broker cleanup')
parser.add_argument('--initial-notice', action='store_true', help='require an explicit synthetic notice choice before password/MFA')
parser.add_argument('--no-codec-id', action='store_true', help='select icif=0 and vary reserved codec bits in video packets')
args = parser.parse_args()
args.video = args.video or args.interactive or args.cancel_after_video
assert not args.no_codec_id or args.video
assert not (args.interactive and args.cancel_after_video)
with tempfile.TemporaryDirectory(prefix='pcoip-gui-desktop-auth-') as directory:
 work = Path(directory)
 cert, key = work / 'broker.pem', work / 'broker.key'
 agent_cert, agent_key = work / 'agent.pem', work / 'agent.key'
 desktop_cert, desktop_key = work / 'desktop.pem', work / 'desktop.key'
 config = work / 'openssl.cnf'
 config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=extensions\nprompt=no\n[dn]\nCN=127.0.0.1\n[extensions]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
 for crt, secret in [(cert,key), (agent_cert,agent_key)]:
  subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-config',str(config),'-keyout',str(secret),'-out',str(crt)],check=True,capture_output=True)
 subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout',str(desktop_key),'-out',str(desktop_cert),'-days','1','-subj','/CN=localhost'],check=True,capture_output=True)
 private=serialization.load_pem_private_key(key.read_bytes(),None)
 agent_private=serialization.load_pem_private_key(agent_key.read_bytes(),None)
 desktop_der=ssl.PEM_cert_to_DER_cert(desktop_cert.read_text());sid=os.urandom(8)
 pin=hashlib.sha256(desktop_der+hashlib.sha256(sid).digest()).digest()
 first=bytearray(os.urandom(33));second=bytearray(os.urandom(33));first[16:32]=pin[16:];second[16:32]=pin[:16];first[32]=0x81;second[32]=0x5a
 tag='SCS1'+base64.b64encode(first).decode()+base64.b64encode(second).decode()+base64.b64encode(sid+b'\x5c').decode()  # real tags: 9 session bytes, no padding
 state={'mode':'normal','requests':[],'aes':None,'ivs':set(),'errors':[],'desktop_port':None,'hello_seen':False,'invite_seen':False,'ack_seen':False,'pong_seen':False,'udp_seen':False,'startup_seen':False,'signaling_bye_ok':False,'agent_password_verified':False,'allocations':0}
 client_exited = threading.Event()
 cancel_requested = threading.Event()
 def encrypted(fragment):
  iv=os.urandom(16);packed=iv+AESGCM(state['aes']).encrypt(iv,fragment.encode(),None)
  return '<authentication-blob>'+base64.b64encode(packed).decode()+'</authentication-blob>'
 def challenge():
  return ('<next-authentication><authentication-methods><method>AUTHENTICATE_VIA_DIALOG</method></authentication-methods><dialog-parameters><prompt>Fixture MFA</prompt><fields>'
   '<field type="read-only-text"><id>account</id><label>Account</label><text>alice</text></field><field type="text"><id>combined</id><label>Password + code</label><text hidden="true" do-not-log="true"></text></field></fields>'
   '<buttons><button is-default="true"><id>verify</id><label>Verify</label></button></buttons></dialog-parameters></next-authentication>')
 def desktop_serve(listener):
  try:
   context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(desktop_cert,desktop_key)
   with listener.accept()[0] as raw:
    raw.settimeout(5)
    with context.wrap_socket(raw,server_side=True) as client:
     wire=b''
     while b'\r\n\r\n' not in wire:wire+=client.recv(4096)
     headers,body=wire.split(b'\r\n\r\n',1)
     length=int(next(line.split(b':',1)[1] for line in headers.split(b'\r\n') if line.lower().startswith(b'content-length:')))
     while len(body)<length:
      chunk=client.recv(4096);assert chunk;body+=chunk
     hello=ET.fromstring(body[:length]).find('HELLO');assert hello.attrib['sessionID']==sid.hex();state['hello_seen']=True
     session_node=hello.find('SESSION');assert session_node.attrib['serverName']=='pcoip-default-sg-sni', 'HELLO serverName must be the target SNI (captured official HELLO)'
     assert hello.findtext('SIGNATURE')==hashlib.sha256(tag.encode()+bytes.fromhex(session_node.attrib['thumbprint'])+b'pcoip-default-sg-sni').hexdigest()
     security=hello.find('SECURITY');pem=security.attrib['public_key']
     compact=''.join(pem.replace('-----BEGIN PUBLIC KEY-----','').replace('-----END PUBLIC KEY-----','').split())
     peer=serialization.load_der_public_key(base64.b64decode(compact));own=ec.generate_private_key(ec.SECP256R1())
     salt=os.urandom(16);xor=bytes(a^b for a,b in zip(salt,base64.b64decode(security.attrib['salt'])))
     shared=own.exchange(ec.ECDH(),peer);key=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=xor,iterations=10000).derive(shared+tag.encode()+xor)
     points=sorted([peer.public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint),own.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)])
     packed=xor+AESGCM(key).encrypt(xor,sid+b''.join(points),None);digest=hashlib.sha256(packed).digest()
     if state['mode']=='bad-token':digest=bytes([digest[0]^1])+digest[1:]
     token=base64.b64encode(digest).decode();public=own.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
     requested=hashlib.sha256((tag+'1.0').encode()).hexdigest();negotiated=hashlib.sha256((tag+'1.01.1').encode()).hexdigest()
     xml=('<PCOIP><VERSION><NEGOTIATION requested="1.0" version="1.1"/><SIGNATURES><REQUESTED>'+requested+'</REQUESTED><NEGOTIATED>'+negotiated+'</NEGOTIATED></SIGNATURES><SECURITY salt="'+base64.b64encode(salt).decode()+'" public_key="'+escape(public)+'" signed_nonce="'+token+'"/></VERSION></PCOIP>').encode()
     reply=b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(xml)).encode()+b'\r\n\r\n'+xml
     for offset in range(0,len(reply),37):client.sendall(reply[offset:offset+37])
     if state['mode']!='bad-token':
      def read_exact(length):
       result=b''
       while len(result)<length:
        part=client.recv(length-len(result))
        if not part:raise EOFError('client closed before expected SSIG')
        result+=part
       return result
      def read_frame():
       header=read_exact(8);assert header[:4]==bytes(4)
       length=int.from_bytes(header[4:],'big');assert 12<=length<=4096
       return read_exact(length)
      def fields(wire):
       result=[];offset=0
       while offset<len(wire):
        name,length=struct.unpack('>4sI',wire[offset:offset+8]);offset+=8
        assert length>0 and offset+length<=len(wire)
        result.append((name,wire[offset:offset+length]));offset+=(length+3)&~3
       assert offset==len(wire)
       return result
      def field(name,value):return struct.pack('>4sI',name,len(value))+value+bytes((-len(value))%4)
      def number(name,value):return field(name,struct.pack('>I',value))
      def send_frame(payload):client.sendall(bytes(4)+struct.pack('>I',len(payload))+payload)
      invite=fields(read_frame());assert invite[0]==(b'ssig',bytes(4));offer=dict(invite[1:]);state['invite_seen']=True
      assert offer[b'ctag']==tag[92:104].encode()  # native ssig_tag = tag[0x5c:0x68];assert len(offer[b'ctag'])==12
      assert hello.attrib['spi']=='0', 'native HELLO spi is 0; the agent adopts a non-zero HELLO spi as its own';assert 256<=int.from_bytes(offer[b'2spi'],'big')<=0x7fffffff
      assert offer[b'psec']==struct.pack('>I',2);assert offer[b'penc']==b'\x00\x01';assert offer[b'pcap']==b'\x01';assert offer[b'pmtu']==struct.pack('>I',1200);assert offer[b'pclr']==b'\x01';assert offer[b'psak']==b'\x01';assert offer[b'pspr']==b'\x04'
      assert int.from_bytes(offer[b'cprt'],'big')>0
      assert offer[b'ticl']==b'h264samptic2';assert offer[b'icp0'].endswith(b'\0');capabilities=json.loads(offer[b'icp0'][:-1]);assert len(offer[b'icp0'])==347;assert capabilities['Subsampling']==['4:4:4','4:2:0'];assert capabilities['Scale']==['Full','Limited'];assert capabilities['Software']['Subsampling']==['4:4:4','4:2:0']
      sections=[int.from_bytes(value,'big') for name,value in invite if name==b'mtyp'];assert sections==list(range(11));assert offer[b'ddce']==struct.pack('>I',1)
      assert offer[b'kmpn']==struct.pack('>I',0), 'native offer sends kmpn=0 (work/local-macos/native-offer)'
      wrapped=offer[b'2key'];assert len(wrapped)==64
      masked=AESGCM(key).decrypt(wrapped[:16],wrapped[16:],None);assert len(masked)==32
      offered_key=masked;assert any(offered_key)  # native disables tag-key scrambling after VERSION (0x48dd8): key is unmasked
      state['offered_key']=offered_key
      send_frame(number(b'ssig',6));assert fields(read_frame())==[(b'ssig',struct.pack('>I',7))];state['pong_seen']=True
      peer_data_key=os.urandom(32);state['peer_data_key']=peer_data_key;iv=os.urandom(16);peer_masked=peer_data_key;wrapped=iv+AESGCM(key).encrypt(iv,peer_masked,None)
      udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp.bind(('127.0.0.1',0));udp.settimeout(5)
      codec=b'tic2' if state['mode']=='wrong-codec' else b'h264'
      answer=number(b'ssig',1)+field(b'cprt',struct.pack('>H',udp.getsockname()[1]))+field(b'penc',b'\x01')+field(b'pcap',b'\x01')+number(b'pmtu',1200)+field(b'pclr',b'\x01')+field(b'pspr',b'\x02')+field(b'psak',b'\x01')+number(b'psec',2)+field(b'2key',wrapped)+number(b'2slt',0x10203040)+number(b'2spi',0x1234)
      answer+=number(b'mtyp',2)+number(b'menb',1)+number(b'menc',3)+field(b'ticl',codec)+field(b'icp0',offer[b'icp0'])+field(b'icif',b'\x00' if args.no_codec_id else b'\x01')+field(b'ticc',b'\x01')
      if state['mode']!='no-display':answer+=number(b'mtyp',3)+number(b'menb',1)+number(b'menc',0)+number(b'ddce',1)
      answer+=number(b'mtyp',4)+number(b'menb',1)+number(b'menc',0)+field(b'kmpa',b'\x00')+number(b'kmpn',1)
      send_frame(answer)
      if state['mode']=='wrong-codec':
       assert client.recv(1)==b'', 'unsupported codec must close without ACK'
      else:
       assert fields(read_frame())==[(b'ssig',struct.pack('>I',3))];state['ack_seen']=True
       # Native capability_neg: ACK, then BYE cause 0x406 (negotiation complete, closing TLS); reply BYE_OK.
       assert fields(read_frame())==[(b'ssig',struct.pack('>I',4)),(b'byec',struct.pack('>I',0x406))];send_frame(number(b'ssig',5));state['bye_406_seen']=True
       # Agent wait_for_close (0x617a70): no UDP service until the client closes TLS after BYE_OK.
       client.settimeout(5);assert client.recv(1)==b'', 'client must close signaling after BYE_OK before UDP activation';state['signaling_closed_before_udp']=True
       packet,remote=udp.recvfrom(1601);assert remote[1]==int.from_bytes(offer[b'cprt'],'big')
       def decode_invite(packet,expected_sequence,expected_control):
        assert len(packet)==68;assert packet[:4]==bytes.fromhex('97a00000');packet=packet[4:]
        spi,sequence=struct.unpack('>II',packet[:8]);assert spi==int.from_bytes(offer[b'2spi'],'big');assert sequence==expected_sequence
        plain=AESGCM(offered_key).decrypt(offer[b'2slt']+packet[8:16],packet[16:],packet[:8])
        assert plain[-2:]==b'\x02\x00';assert plain[-4:-2]==bytes(2)
        assert plain[:4]==b'\x09\x08\x0c\x00'
        assert struct.unpack('>HHII',plain[4:16])==(expected_control,65535,0x100,0)
        assert plain[16:28]==bytes(12)
       decode_invite(packet,0,1)
       # Drop the first authenticated invitation to exercise bounded retry and
       # ensure retransmission obtains a fresh outer encryption sequence/IV.
       retry,remote_retry=udp.recvfrom(1601);assert remote_retry==remote;decode_invite(retry,1,2);assert retry[12:20]!=packet[12:20]
       nonce=struct.pack('>I',0x10203040)+bytes.fromhex('0000000100000002')
       header=struct.pack('>II',0x1234,0)+nonce[4:]
       plain=b'\x09\x08\x0c\x00'+struct.pack('>HHII',1,65535,0x200,0)+bytes(12)+b'\x00\x00\x02\x00'
       response=bytes.fromhex('97a00000')+header+AESGCM(peer_data_key).encrypt(nonce,plain,header[:8]);assert len(response)==68
       # A corrupt authenticated packet must be ignored without poisoning the
       # receive sequence state; the following valid packet uses the same seq.
       corrupt=response[:-1]+bytes([response[-1]^1]);udp.sendto(corrupt,remote);udp.sendto(response,remote)
       state['udp_seen']=True
       # Wait for authenticated post-activation startup traffic before closing.
       # Like the agent, consume the client's NO_ECN_SUPPORT (0x1000) and
       # activation-state notification (0x20) data-manager control packets.
       while True:
        startup, startup_remote = udp.recvfrom(1601)
        assert startup_remote == remote
        startup_plain = AESGCM(offered_key).decrypt(offer[b'2slt'] + startup[12:20], startup[20:], startup[4:12])
        if not (startup_plain[0] == 9 and startup_plain[1] & 8 and int.from_bytes(startup_plain[8:12], 'big') in (0x1000, 0x20)): break
        state['client_no_ecn_seen'] = state.get('client_no_ecn_seen', False) or int.from_bytes(startup_plain[8:12], 'big') == 0x1000
       assert startup_plain[0] == 8, 'expected authenticated FCC startup before HDC'
       state['startup_seen'] = True
       if args.video:
        # Same bounded wire constructions as the existing runtime fixture.
        # Every datagram uses a distinct IV/outer sequence under the peer key.
        outer_sequence = 1
        def send_media(channel, flags, sequence, acknowledgement, tags, body):
         nonlocal outer_sequence
         inner_padding = (12 - len(body)) & 15
         plain = struct.pack('>BBBBHHII', channel, flags, inner_padding, 0, sequence, acknowledgement, *tags) + body + bytes(inner_padding)
         padding = (-(len(plain) + 2)) & 3
         plain += bytes(padding) + bytes([padding, 0])
         iv = struct.pack('>II', 1, outer_sequence + 2)
         header = struct.pack('>II', 0x1234, outer_sequence) + iv
         nonce = struct.pack('>I', 0x10203040) + iv
         transport = {2: 0x95000000, 8: 0x97810000, 9: 0x95020000, 10: 0x95430000}[channel]
         udp.sendto(struct.pack('>I', transport) + header + AESGCM(peer_data_key).encrypt(nonce, plain, header[:8]), remote)
         outer_sequence += 1
        def sar(payload, user_header):
         return user_header + struct.pack('>IHBB', len(payload), len(payload), 4, 0) + payload
        def decode_media(packet):
         plain = AESGCM(offered_key).decrypt(offer[b'2slt'] + packet[12:20], packet[20:], packet[4:12])
         plain = plain[:len(plain)-plain[-2]-2]
         return plain, plain[16:len(plain)-plain[2]]
        # Native server startup opens FCC user4 before requesting HDC user0.
        # DDC user0 shares the same reliable channel8 sequence space.
        fcc_sequence = 0
        packet = startup
        while True:
         plain, body = decode_media(packet)
         assert plain[0] != 10, 'HDC invitation preceded server comm_control'
         if plain[0] == 8 and plain[1] & 1:
          sequence = int.from_bytes(plain[4:6], 'big')
          if body[:3] in (bytes.fromhex('000001'), bytes.fromhex('040001')):
           user = body[0]
           send_media(8, 3, fcc_sequence, sequence, (0, 0), sar(b'\x02', bytes([user, 0, 2, 0])))
           fcc_sequence += 1
           if user == 4:
            send_media(8, 3, fcc_sequence, sequence, (0, 0), sar(bytes.fromhex('0000000100000001'), bytes.fromhex('04000000')))
            fcc_sequence += 1
            break
          else:
           send_media(8, 2, fcc_sequence, sequence, (0, 0), b'')
         packet, address = udp.recvfrom(1601)
         assert address == remote
        while True:
         packet, address = udp.recvfrom(1601)
         assert address == remote
         plain, body = decode_media(packet)
         if plain[0] == 8:
          if plain[1] & 1:
           send_media(8, 2, fcc_sequence, int.from_bytes(plain[4:6], 'big'), (0, 0), b'')
          continue
         # Imaging UFCC user2 invitation on unreliable channel9; left unanswered.
         if plain[0] == 9 and not plain[1] & 8: continue
         assert plain[0] == 10 and body[:3] == bytes.fromhex('000001'), 'expected requested HDC startup'
         break
        state['kmp_fcc_control_verified'] = True
        send_media(10, 3, 0, 0, (0, 0), sar(b'\x02', b'\x00\x00\x02\x00'))
        send_media(10, 3, 1, 0, (0, 0), sar(bytes.fromhex('000a000000000001'), bytes(4)))
        clip = (root / 'rust/tests/fixtures/video/baseline-320x180.h264').read_bytes()
        pieces = [clip[offset:offset+900] for offset in range(0, len(clip), 900)]
        for index, part in enumerate(pieces):
         high_tag = ((index % 4) << 21 if args.no_codec_id else 0) | (8 << 8)
         send_media(2, 1, 100+index, 0, (index | (0x8000 if index+1==len(pieces) else 0), high_tag), part)
         time.sleep(.002)
        state['video_sent'] = True
        # Keep the worker alive for native decoder callbacks and optional UI input.
        deadline = time.monotonic() + (90 if args.interactive else 1)
        udp.settimeout(.2)
        records = []
        seen = set()
        while time.monotonic() < deadline:
         if client_exited.is_set(): break
         try: packet, address = udp.recvfrom(1601)
         except socket.timeout: continue
         assert address == remote
         plain = AESGCM(offered_key).decrypt(offer[b'2slt'] + packet[12:20], packet[20:], packet[4:12])
         end = len(plain) - plain[-2] - 2
         plain = plain[:end]
         body = plain[16:len(plain)-plain[2]]
         if plain[0] == 8 and plain[1] & 1:
          send_media(8, 2, fcc_sequence, int.from_bytes(plain[4:6], 'big'), (0, 0), b'')
          continue
         if plain[0] != 10 or not plain[1] & 1: continue
         sequence = int.from_bytes(plain[4:6], 'big')
         send_media(10, 2, 2, sequence, (0, 0), b'')
         if sequence in seen: continue
         seen.add(sequence)
         if body[:4] != bytes(4) or len(body) < 12: continue
         total, length, kind, reserved = struct.unpack('>IHBB', body[4:12])
         assert kind == 4 and total == length == len(body)-12
         payload = body[12:]
         if len(payload) % 20: continue
         records.extend(payload[offset:offset+20] for offset in range(0, len(payload), 20))
         key_flags = {record[16] & 1 for record in records if record[:4] == bytes.fromhex('000a0001') and int.from_bytes(record[8:12], 'big') == 0x1e}
         pointer = any(record[:4] == bytes.fromhex('000a0002') for record in records)
         if key_flags == {0, 1} and pointer:
          state['native_keyboard_pointer_verified'] = True
          break
        if args.interactive: assert state.get('native_keyboard_pointer_verified'), 'native window input was not observed'
       if args.cancel_after_video:
        cancel_requested.set()
       else:
        # Signaling closed after BYE 0x406 (native neg_complete), so the server
        # ends the session over UDP with a data-manager BYE (control 0x400).
        iv = struct.pack('>II', 2, 1)
        hdr = struct.pack('>II', 0x1234, 1000) + iv
        plain = b'\x09\x08\x0c\x00' + struct.pack('>HHII', 2, 65535, 0x400, 0) + bytes(12) + b'\x00\x00\x02\x00'
        udp.sendto(bytes.fromhex('97a00000') + hdr + AESGCM(peer_data_key).encrypt(struct.pack('>I', 0x10203040) + iv, plain, hdr[:8]), remote)
        state['server_udp_bye_sent'] = True
       # The worker answers BYE_OK (server close) or sends its own BYE (local cancel) over UDP.
       udp.settimeout(10)
       while True:
        packet, _ = udp.recvfrom(4096)
        control_plain = AESGCM(offered_key).decrypt(offer[b'2slt'] + packet[12:20], packet[20:], packet[4:12])
        if control_plain[1] & 8 and struct.unpack('>I', control_plain[8:12])[0] in (0x400, 0x800):
         state['client_udp_close_seen'] = True
         break
      udp.close()


  except Exception as error:state['errors'].append('synthetic desktop assertion failed at line ' + str(traceback.extract_tb(error.__traceback__)[-1].lineno))
  finally:listener.close()

 class Handler(http.server.BaseHTTPRequestHandler):
  protocol_version='HTTP/1.1'
  def log_message(self,*args):pass
  def do_POST(self):
   try:
    assert self.path=='/pcoip-broker/xml'
    command=list(ET.fromstring(self.rfile.read(int(self.headers['Content-Length']))))[0]
    method=command.get('method');state['requests'].append(command.tag if method is None else method)
    log_id=self.headers.get('Client-Log-Id');assert log_id and len(log_id)==36
    if command.tag=='hello':
     state['log_id']=log_id
     body='<hello-resp><next-authentication><authentication-methods><method>AUTHENTICATE_VIA_PASSWORD</method></authentication-methods><domains><domain>EXAMPLE</domain></domains></next-authentication><session-certificate><certificate-list><certificate>'+escape(cert.read_text())+'</certificate></certificate-list></session-certificate></hello-resp>'
     if args.initial_notice:
      body=body.replace('<method>AUTHENTICATE_VIA_PASSWORD</method>', '<method>AUTHENTICATE_VIA_DISCLAIMER</method>').replace('</authentication-methods>', '</authentication-methods><disclaimer>Nonbinding synthetic fixture notice before sign-in.</disclaimer>')
    else:
     assert self.headers.get('Cookie')=='session=fixture'
     assert log_id==state['log_id']
     if command.tag=='authenticate' and method=='disclaimer':
      assert args.initial_notice and state['aes'] is None
      assert [node.tag for node in command]==['accept'] and command.findtext('accept')=='DISCLAIMER_ACCEPTED'
      body='<authenticate-resp method="disclaimer"><result><result-id>AUTH_SUCCESSFUL_AND_INCOMPLETE</result-id></result><next-authentication><authentication-methods><method>AUTHENTICATE_VIA_PASSWORD</method></authentication-methods></next-authentication></authenticate-resp>'
     elif command.tag=='authenticate':
      aes=private.decrypt(base64.b64decode(command.findtext('session-encryption-key')),padding.PKCS1v15())
      assert len(aes)==32
      if state['aes'] is not None:assert aes==state['aes']
      state['aes']=aes
      packed=base64.b64decode(command.findtext('authentication-blob'));assert packed[:16] not in state['ivs'];state['ivs'].add(packed[:16])
      plaintext=AESGCM(aes).decrypt(packed[:16],packed[16:],None)
      if method=='password':
       assert command.findtext('username')=='alice' and command.findtext('domain')=='EXAMPLE'
       assert ET.fromstring(plaintext).text=='fixture-password<&'
       body='<authenticate-resp method="password"><result><result-id>AUTH_SUCCESSFUL_AND_INCOMPLETE</result-id></result>'+encrypted(challenge())+'</authenticate-resp>'
      else:
       assert method=='dialog'
       fragment=ET.fromstring(b'<fragment>'+plaintext+b'</fragment>')
       fields=fragment.findall('fields/field');assert [f.findtext('id') for f in fields]==['account','combined']
       assert fields[0].findtext('text')=='alice' and fields[1].findtext('text')=='fixture-password<&123456'
       assert all(f.find('text').get('do-not-log')=='true' for f in fields)
       assert fragment.findtext('button-id')=='verify'
       body='<authenticate-resp method="dialog"><result><result-id>AUTH_SUCCESSFUL_AND_COMPLETE</result-id></result></authenticate-resp>'
     elif command.tag=='get-resource-list':
      assert command.findtext('protocols/protocol')=='PCOIP'
      body='<get-resource-list-resp><result><result-id>LIST_SUCCESSFUL</result-id></result>'+encrypted('<resource><resource-name>Fixture desktop</resource-name><resource-id>fixture-1</resource-id><resource-type>DESKTOP</resource-type><protocols><protocol>PCOIP</protocol></protocols></resource>')+'</get-resource-list-resp>'
     elif command.tag=='allocate-resource':
      state['allocations']+=1
      auth=command.find('authenticate-session-resp');metadata=ET.tostring(command.find('client-info'))
      assert command.findtext('protocol')=='PCOIP'
      if state['allocations']==1:
       assert command.findtext('resource-id')=='fixture-1' and auth is None
       state['allocation_metadata']=metadata
       body='<allocate-resource-resp><result><result-id>ALLOC_PENDING_AUTHENTICATION</result-id></result><authenticate-session method="password"><domains><domain>EXAMPLE</domain></domains></authenticate-session><session-certificate><certificate-list><certificate>'+escape(agent_cert.read_text())+'</certificate></certificate-list></session-certificate></allocate-resource-resp>'
      else:
       assert state['allocations']==2 and auth is not None and command.find('resource-id') is None
       assert metadata==state['allocation_metadata']
       assert auth.get('method')=='password' and auth.findtext('username')=='desktop-alice' and auth.findtext('domain')=='EXAMPLE'
       aes=agent_private.decrypt(base64.b64decode(auth.findtext('session-encryption-key')),padding.PKCS1v15());assert aes==state['aes']
       packed=base64.b64decode(auth.findtext('authentication-blob'));assert packed[:16] not in state['ivs'];state['ivs'].add(packed[:16])
       plaintext=AESGCM(aes).decrypt(packed[:16],packed[16:],None)
       assert plaintext==b'<password>fixture-desktop-password&lt;&amp;</password>\r\n'
       state['agent_password_verified']=True
       target='<target><ip-address>127.0.0.1</ip-address><hostname>fixture-agent</hostname><sni>pcoip-default-sg-sni</sni><port>'+str(state['desktop_port'])+'</port><session-id>fixture-session-private</session-id><connect-tag>'+tag+'</connect-tag></target>'
       body='<allocate-resource-resp><result><result-id>ALLOC_SUCCESSFUL</result-id></result>'+encrypted(target)+'</allocate-resource-resp>'
     elif command.tag=='bye':
      assert len(command)==0 and command.text is None
      body='<bye-resp/>'
     else:raise AssertionError('unexpected broker request')
    payload=('<pcoip-client version="2.2">'+body+'</pcoip-client>').encode()
    self.send_response(200);self.send_header('Content-Length',str(len(payload)))
    if command.tag=='hello':self.send_header('Set-Cookie','session=fixture; Secure; HttpOnly; Path=/')
    self.end_headers();self.wfile.write(payload)
   except Exception:
    state['errors'].append('synthetic broker assertion failed');self.send_error(500)
 server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
 context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key)
 server.socket=context.wrap_socket(server.socket,server_side=True)
 broker_thread=threading.Thread(target=server.serve_forever,daemon=True);broker_thread.start()
 listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(10)
 state['desktop_port']=listener.getsockname()[1]
 desktop_thread=threading.Thread(target=desktop_serve,args=(listener,),daemon=True);desktop_thread.start()
 messages=[{'server':f'https://127.0.0.1:{server.server_port}','username':'alice','domain':'EXAMPLE','password':'fixture-password<&','ca':str(cert),'hostname':'Fixture','device_id':'synthetic-device'},
  {'challenge_id':1,'button_id':'verify','fields':[{'id':'combined','text':'fixture-password<&123456'}]},
  {'resource_id':'fixture-1'},
  {'challenge_id':2,'button_id':'connect','fields':[{'id':'username','text':'desktop-alice'},{'id':'domain','text':'EXAMPLE'},{'id':'password','text':'fixture-desktop-password<&'}]}]
 if args.initial_notice:
  for message in messages:
   if 'challenge_id' in message: message['challenge_id']+=1
  messages.insert(1, {'challenge_id':1,'button_id':'accept','fields':[]})
 started=time.monotonic()
 try:
  process=subprocess.Popen([str(args.binary),'gui-session'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=dict(os.environ,PCOIP_LOG_DIR=os.environ.get('PCOIP_TEST_LOG_DIR') or str(Path(directory)/'logs')))
  process.stdin.write(''.join(json.dumps(v)+'\n' for v in messages));process.stdin.flush()
  stdout, stderr = [], []
  def collect_stdout():
   for line in process.stdout:
    stdout.append(line)
    if json.loads(line).get('event') == 'ended': process.stdin.close()
  output_thread = threading.Thread(target=collect_stdout, daemon=True);output_thread.start()
  error_thread = threading.Thread(target=lambda: stderr.append(process.stderr.read()), daemon=True);error_thread.start()
  def cancel_frontend():
   if cancel_requested.wait(110) and process.poll() is None:
    state['cancel_at'] = time.monotonic()
    process.stdin.close()
  if args.cancel_after_video: threading.Thread(target=cancel_frontend, daemon=True).start()
  try: process.wait(timeout=110 if args.interactive else 25)
  except subprocess.TimeoutExpired:
   process.kill();process.wait();raise
  output_thread.join(3);error_thread.join(3)
  result=subprocess.CompletedProcess(process.args,process.returncode,''.join(stdout),''.join(stderr))
 finally:
  client_exited.set()
  server.shutdown();server.server_close();broker_thread.join(3);desktop_thread.join(5)
 diagnostic_events = [json.loads(line) for line in result.stdout.splitlines()]
 if state['errors']:
  print(json.dumps({'failure_stages':[{k:e[k] for k in ['event','stage','message','frames','media_activated','input_activated'] if k in e} for e in diagnostic_events if e['event'] in ['error','session_result']]}))
 assert not desktop_thread.is_alive(),'synthetic desktop did not exit'
 assert not state['errors'],'; '.join(state['errors'])
 assert result.returncode==0,'GUI backend process failed'
 events=[json.loads(line) for line in result.stdout.splitlines()]
 secrets=['fixture-password','fixture-desktop-password','123456','fixture-session-private',tag,base64.b64encode(first).decode(),base64.b64encode(second).decode(),pin.hex()]
 for name in ['offered_key','peer_data_key']:
  if state.get(name) is not None:secrets += [state[name].hex(),base64.b64encode(state[name]).decode()]
 assert all(secret not in result.stdout+result.stderr for secret in secrets),'private fixture data exposed'
 assert state['requests']==['hello']+(['disclaimer'] if args.initial_notice else [])+['password','dialog','get-resource-list','allocate-resource','allocate-resource','bye']
 assert state['agent_password_verified'] and all(state[name] for name in ['hello_seen','invite_seen','ack_seen','pong_seen','udp_seen','startup_seen','bye_406_seen','client_udp_close_seen'])
 if not args.cancel_after_video: assert state['server_udp_bye_sent']
 if args.cancel_after_video: assert time.monotonic() - state['cancel_at'] < 3, 'frontend EOF cleanup exceeded AppKit fallback'
 challenges=[e for e in events if e['event']=='authentication_challenge'];assert [e['challenge_id'] for e in challenges]==([1,2,3] if args.initial_notice else [1,2])
 if args.initial_notice: assert challenges[0]['kind']=='disclaimer' and challenges[0]['fields']==[]
 assert challenges[-1]['fields'][2]['hidden'] and challenges[-1]['fields'][2]['value']==''
 assert any(e['event']=='opening_desktop' for e in events)
 sessions=[e for e in events if e['event']=='session_result'];assert len(sessions)==1 and sessions[0]['media_activated'] is True
 assert (sessions[0]['frames'] > 0 and sessions[0]['input_activated'] is True) if args.video else (sessions[0]['frames']==0 and sessions[0]['input_activated'] is False)
 errors=[e for e in events if e['event']=='error']
 if args.video:
  assert not errors and any(e['event']=='ended' for e in events), 'video GUI outcome failed'
 else:
  assert len(errors)==1 and errors[0]['stage']=='first-video','unexpected GUI outcome stage'
  assert not any(e['event']=='ended' for e in events),'fixture supplied no video'
 report={'binary':str(args.binary.resolve()),'binary_sha256':hashlib.sha256(args.binary.read_bytes()).hexdigest(),'scenario':'gui-password-mfa-agent-password-video-frontend-cancel' if args.cancel_after_video else ('gui-password-mfa-allocation-auth-desktop-video' if args.video else 'gui-password-mfa-allocation-auth-desktop-activation'),'passed':True,'broker_requests':state['requests'],'challenge_ids':[1,2],'agent_password_decrypted_and_verified':True,'pinned_desktop_tls_and_modern_mutual_auth':True,'h264_420_ddc_kmp_negotiated':True,'encrypted_udp_activation':True,'authenticated_post_activation_startup':True,'kmp_fcc_control_verified':state.get('kmp_fcc_control_verified',False),'peer_signaling_bye_acknowledged':state['signaling_bye_ok'],'local_signaling_bye_observed':True,'frontend_eof_cancelled_active_desktop':args.cancel_after_video,'cancel_cleanup_seconds':round(time.monotonic()-state['cancel_at'],3) if args.cancel_after_video else None,'session_result':sessions[0],'native_keyboard_pointer_verified':state.get('native_keyboard_pointer_verified',False),'expected_terminal_stage':errors[0]['stage'] if errors else None,'elapsed_seconds':round(time.monotonic()-started,3),'scope':'One synthetic loopback peer and GUI private stdin/stdout pipe on macOS. Video/input scope is recorded explicitly; does not establish real-server interoperability or complete native-client equivalence.'}
 report['initial_notice_before_password_verified'] = args.initial_notice
 report['codec_id_field_selected'] = not args.no_codec_id
 report['reserved_codec_bits_varied'] = args.no_codec_id
 report['numpad_flag_offered_and_selected'] = True
 report['challenge_ids'] = [e['challenge_id'] for e in challenges]
 args.report.parent.mkdir(parents=True,exist_ok=True);args.report.write_text(json.dumps(report,indent=2)+'\n')
 print('One GUI private-pipe authentication/desktop scenario passed; see report for video/input scope.')
