"""Verify the Rust broker login sequence against local HTTPS, not a real HP broker."""
import http.server,ssl,threading,subprocess,tempfile,json,base64,os
from pathlib import Path
import xml.etree.ElementTree as ET
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from xml.sax.saxutils import escape
root=Path(__file__).resolve().parents[1];binary=root/'rust/target/debug/pcoip-rs';checks=[]
with tempfile.TemporaryDirectory(prefix='pcoip-broker-test-') as directory:
 cert=Path(directory)/'cert.pem';key=Path(directory)/'key.pem'
 subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1','-addext','basicConstraints=critical,CA:FALSE','-addext','extendedKeyUsage=serverAuth'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 private=serialization.load_pem_private_key(key.read_bytes(),None)
 state={'mode':'normal','requests':[],'aes':None,'errors':[]}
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
      plain=b'<target><ip-address>192.0.2.10</ip-address><hostname>desktop.test</hostname><sni>desktop.test</sni><port>4172</port><session-id>private-session</session-id><connect-tag>private-connect-tag</connect-tag></target>'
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
 def run(mode,allocate=False):
  state.update(mode=mode,requests=[],aes=None,errors=[]);report=Path(directory)/'report.json'
  result=subprocess.run([str(binary),'resources','--server',f'https://127.0.0.1:{server.server_port}','--ca',str(cert),'--username','alice','--domain','EXAMPLE','--password-stdin','--report',str(report)]+(['--allocate-resource','desktop-1'] if allocate else []),input='test-only<&\n',text=True,capture_output=True,timeout=20)
  assert not state['errors'],state['errors']
  for secret in ['test-only','private-session','private-connect-tag']:
   assert secret not in result.stdout+result.stderr+report.read_text()
  return result,json.loads(report.read_text()),list(state['requests'])
 result,report,requests=run('normal');assert result.returncode==0,(result.stdout,result.stderr);assert 'Test desktop' in result.stdout;assert requests==['hello','authenticate','get-resource-list','bye'];assert report['resource_count']==1;checks.append('TLS hello, RSA/AES password, cookie reuse, encrypted resource list all succeed')
 result,report,requests=run('auth-failed');assert result.returncode!=0 and requests==['hello','authenticate','bye'];assert report['stage']=='authenticate';checks.append('failed authentication stops before resource request')
 result,report,requests=run('bad-tag');assert result.returncode!=0 and 'cryptographic' in result.stderr;assert report['stage']=='resource-list';checks.append('modified encrypted response is rejected')
 result,report,requests=run('normal',True);assert result.returncode==0,(result.stdout,result.stderr);assert requests==['hello','authenticate','get-resource-list','allocate-resource','bye'];assert report['allocation']=='ready';checks.append('encrypted allocation handoff succeeds without logging session credentials')
 result,report,requests=run('pending',True);assert result.returncode==0;assert report['allocation']=='pending-retry';checks.append('pending allocation remains pending rather than reporting a ready session')
 server.shutdown();server.server_close();thread.join()
(root/'analysis/broker-session-checks.json').write_text(json.dumps({'checks':checks,'scope':'Local synthetic HTTPS fixture only; no real HP broker interoperability established'},indent=2)+'\n');print('\n'.join(checks))
