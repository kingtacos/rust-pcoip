"""Exercise broker allocation through pinned desktop TLS and modern VERSION authentication.
Synthetic local servers only; this does not establish HP server interoperability.
"""
import http.server,ssl,threading,subprocess,tempfile,json,base64,os,socket,hashlib,struct
from pathlib import Path
import xml.etree.ElementTree as ET
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding,ec
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from xml.sax.saxutils import escape
root=Path(__file__).resolve().parents[1];binary=root/'rust/target/debug/pcoip-rs';checks=[]
with tempfile.TemporaryDirectory(prefix='pcoip-broker-test-') as directory:
 cert=Path(directory)/'cert.pem';key=Path(directory)/'key.pem'
 subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1','-addext','basicConstraints=critical,CA:FALSE','-addext','extendedKeyUsage=serverAuth'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 private=serialization.load_pem_private_key(key.read_bytes(),None)
 desktop_cert=Path(directory)/'desktop.pem';desktop_key=Path(directory)/'desktop-key.pem'
 subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout',str(desktop_key),'-out',str(desktop_cert),'-days','1','-subj','/CN=localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 desktop_der=ssl.PEM_cert_to_DER_cert(desktop_cert.read_text());sid=b'12345678'
 pin=hashlib.sha256(desktop_der+hashlib.sha256(sid).digest()).digest()
 first=bytearray(os.urandom(33));second=bytearray(os.urandom(33));first[16:32]=pin[16:];second[16:32]=pin[:16];first[32]=0x81;second[32]=0x5a
 tag='SCS1'+base64.b64encode(first).decode()+base64.b64encode(second).decode()+base64.b64encode(sid+b'\x5c').decode()  # real tags: 9 session bytes, no padding
 state={'mode':'normal','requests':[],'aes':None,'errors':[],'desktop_port':None,'hello_seen':False,'invite_seen':False,'ack_seen':False,'pong_seen':False}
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
      wrapped=offer[b'2key'];assert len(wrapped)==64
      masked=AESGCM(key).decrypt(wrapped[:16],wrapped[16:],None);assert len(masked)==32
      offered_key=masked;assert any(offered_key)  # native disables tag-key scrambling after VERSION (0x48dd8): key is unmasked
      state['offered_key']=offered_key
      send_frame(number(b'ssig',6));assert fields(read_frame())==[(b'ssig',struct.pack('>I',7))];state['pong_seen']=True
      peer_data_key=os.urandom(32);state['peer_data_key']=peer_data_key;iv=os.urandom(16);peer_masked=peer_data_key;wrapped=iv+AESGCM(key).encrypt(iv,peer_masked,None)
      udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp.bind(('127.0.0.1',0));udp.settimeout(5)
      codec=b'tic2' if state['mode']=='wrong-codec' else b'h264'
      answer=number(b'ssig',1)+field(b'cprt',struct.pack('>H',udp.getsockname()[1]))+field(b'penc',b'\x01')+field(b'pcap',b'\x01')+number(b'pmtu',1200)+field(b'pclr',b'\x01')+field(b'pspr',b'\x02')+field(b'psak',b'\x01')+number(b'psec',2)+field(b'2key',wrapped)+number(b'2slt',0x10203040)+number(b'2spi',0x1234)
      answer+=number(b'mtyp',2)+number(b'menb',1)+number(b'menc',3)+field(b'ticl',codec)+field(b'icp0',offer[b'icp0'])+field(b'icif',b'\x01')+field(b'ticc',b'\x01')
      if state['mode']!='no-display':answer+=number(b'mtyp',3)+number(b'menb',1)+number(b'menc',0)+number(b'ddce',1)
      answer+=number(b'mtyp',4)+number(b'menb',1)+number(b'menc',0)+field(b'kmpa',b'\x00')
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
      udp.close()


  except Exception as error:state['errors'].append(repr(error))
  finally:listener.close()

 class Handler(http.server.BaseHTTPRequestHandler):
  protocol_version='HTTP/1.1'
  def log_message(self,*args):pass
  def do_POST(self):
   try:
    assert self.path=='/pcoip-broker/xml'
    body=ET.fromstring(self.rfile.read(int(self.headers['Content-Length'])))
    command=list(body)[0];state['requests'].append(command.tag)
    if command.tag=='hello':
     response='<hello-resp><next-authentication><authentication-methods><method>AUTHENTICATE_VIA_PASSWORD</method></authentication-methods><domains><domain>EXAMPLE</domain></domains></next-authentication><session-certificate><certificate-list><certificate>'+escape(cert.read_text())+'</certificate></certificate-list></session-certificate></hello-resp>'
    else:
     assert self.headers.get('Cookie')=='session=fixture'
     if command.tag=='authenticate':
      assert command.attrib['method']=='password';assert command.findtext('username')=='alice';assert command.findtext('domain')=='EXAMPLE'
      aes=private.decrypt(base64.b64decode(command.findtext('session-encryption-key')),padding.PKCS1v15());assert len(aes)==32;state['aes']=aes
      packed=base64.b64decode(command.findtext('authentication-blob'));plain=AESGCM(aes).decrypt(packed[:16],packed[16:],None)
      assert plain==b'<password>test-only&lt;&amp;</password>'
      result='AUTH_FAILED' if state['mode']=='auth-failed' else 'AUTH_SUCCESSFUL_AND_COMPLETE'
      response='<authenticate-resp><result><result-id>'+result+'</result-id></result></authenticate-resp>'
     elif command.tag=='get-resource-list':
      assert command.findtext('protocols/protocol')=='PCOIP'
      plain=b'<resource><resource-name>Test desktop</resource-name><resource-id>desktop-1</resource-id><resource-type>DESKTOP</resource-type><protocols><protocol>PCOIP</protocol></protocols><resource-state>AVAILABLE</resource-state></resource>'
      iv=os.urandom(16);packed=iv+AESGCM(state['aes']).encrypt(iv,plain,None)
      if state['mode']=='bad-tag':packed=packed[:-1]+bytes([packed[-1]^1])
      response='<get-resource-list-resp><result><result-id>LIST_SUCCESSFUL</result-id></result><authentication-blob>'+base64.b64encode(packed).decode()+'</authentication-blob></get-resource-list-resp>'
     elif command.tag=='allocate-resource':
      assert command.findtext('resource-id')=='desktop-1'
      assert command.findtext('protocol')=='PCOIP'
      result='ALLOC_PENDING_TRY_AGAIN' if state['mode']=='pending' else 'ALLOC_SUCCESSFUL'
      plain=('<target><ip-address>127.0.0.1</ip-address><hostname>fixture-agent</hostname><sni>pcoip-default-sg-sni</sni><port>'+str(state['desktop_port'])+'</port><session-id>private-session</session-id><connect-tag>'+tag+'</connect-tag></target>').encode()
      iv=os.urandom(16);packed=iv+AESGCM(state['aes']).encrypt(iv,plain,None)
      response='<allocate-resource-resp><result><result-id>'+result+'</result-id></result><authentication-blob>'+base64.b64encode(packed).decode()+'</authentication-blob></allocate-resource-resp>'
     elif command.tag=='bye':response='<bye-resp/>'
     else:raise ValueError('Unexpected command '+command.tag)
    payload=('<pcoip-client version="2.2">'+response+'</pcoip-client>').encode()
    self.send_response(200);self.send_header('Content-Type','text/xml');self.send_header('Content-Length',str(len(payload)))
    if command.tag=='hello':self.send_header('Set-Cookie','session=fixture; Secure; HttpOnly; Path=/')
    self.end_headers();self.wfile.write(payload)
   except Exception as error:
    state['errors'].append(str(error));self.send_error(500)
 server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key);server.socket=context.wrap_socket(server.socket,server_side=True);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
 def run(mode):
  state.update(mode=mode,requests=[],aes=None,errors=[],hello_seen=False,invite_seen=False,ack_seen=False,pong_seen=False,udp_seen=False,offered_key=None,peer_data_key=None)
  listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(10);state['desktop_port']=listener.getsockname()[1]
  desktop=threading.Thread(target=desktop_serve,args=(listener,),daemon=True);desktop.start()
  report=Path(directory)/'report.json'
  result=subprocess.run([str(binary),'resources','--server',f'https://127.0.0.1:{server.server_port}','--ca',str(cert),'--username','alice','--domain','EXAMPLE','--password-stdin','--report',str(report),'--allocate-resource','desktop-1','--probe-session','--negotiate-media','--activate-media'],input='test-only<&\n',text=True,capture_output=True,timeout=20)
  desktop.join(10);assert not desktop.is_alive();assert not state['errors'],state['errors'];assert state['hello_seen']
  assert state['requests']==['hello','authenticate','get-resource-list','allocate-resource','bye'],state['requests']
  for secret in ['test-only','private-session',tag,base64.b64encode(first).decode(),base64.b64encode(second).decode(),pin.hex()]+[encoding(value) for name in ['offered_key','peer_data_key'] if (value:=state.get(name)) is not None for encoding in [bytes.hex,lambda value:base64.b64encode(value).decode()]]:
   assert secret not in result.stdout+result.stderr+report.read_text()
  return result,json.loads(report.read_text())
 result,report=run('normal');assert result.returncode==0,(result.stdout,result.stderr);assert report['desktop_authentication']=='verified';assert report['negotiated_session_version']=='1.1';assert report['media_negotiation']=='h264-kmp';assert report['display_channel_enabled'] is True;assert report['media_activation']=='verified';assert state['udp_seen'];assert state['invite_seen'] and state['ack_seen'] and state['pong_seen'];checks.append('HTTPS broker login, encrypted allocation, SCS-bound TLS, fragmented VERSION, modern ECDH authentication, masked AES keys, ping/pong, H.264/DDC/KMP INVITE/ACK, authenticated UDP activation and loss retry succeed end to end')
 result,report=run('no-display');assert result.returncode==0,(result.stdout,result.stderr);assert report['display_channel_enabled'] is False;assert report['media_activation']=='verified';checks.append('a peer omitting DDC remains compatible with the H.264/KMP activation diagnostic')
 result,report=run('bad-token');assert result.returncode!=0,(result.stdout,result.stderr);assert report['stage']=='desktop-authentication';assert 'desktop_authentication' not in report;checks.append('tampered peer verification token rejects desktop authentication before media negotiation')
 result,report=run('wrong-codec');assert result.returncode!=0,(result.stdout,result.stderr);assert 'media_negotiation' not in report;assert report['desktop_authentication']=='verified';assert state['invite_seen'] and state['pong_seen'] and not state['ack_seen'];checks.append('unsupported negotiated codec closes signaling without ACK or successful media report')
 server.shutdown();server.server_close();thread.join()
(root/'analysis/desktop-session-checks.json').write_text(json.dumps({'checks':checks,'scope':'Local synthetic broker and desktop only; no real HP server or remote video/input interoperability established'},indent=2)+'\n');print('\n'.join(checks))
