"""Exercise the Rust CLI against a local HTTPS broker fixture (not a PCoIP server)."""
import http.server,ssl,threading,subprocess,tempfile,json,argparse
from pathlib import Path
import xml.etree.ElementTree as ET
root=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--binary',type=Path,default=root/'rust/target/release/pcoip-rs')
parser.add_argument('--report',type=Path,default=root/'work/local-macos/transport-native-checks.json')
args=parser.parse_args();binary=args.binary;checks=[]
with tempfile.TemporaryDirectory(prefix='pcoip-tls-') as d:
 cert=Path(d)/'cert.pem';key=Path(d)/'key.pem'
 subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1','-addext','basicConstraints=critical,CA:FALSE','-addext','extendedKeyUsage=serverAuth'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 state={'mode':'normal','requests':[]}
 class Handler(http.server.BaseHTTPRequestHandler):
  protocol_version='HTTP/1.1'
  def log_message(self,*a):pass
  def do_POST(self):
   body=self.rfile.read(int(self.headers['Content-Length']));request=ET.fromstring(body)
   state['requests'].append({'path':self.path,'root':request.tag,'version':request.attrib['version'],'content_type':self.headers.get('Content-Type'),'user_agent':self.headers.get('User-Agent')})
   if state['mode']=='redirect':self.send_response(302);self.send_header('Location','https://127.0.0.1:1/');payload=b''
   elif state['mode']=='oversized':self.send_response(200);self.send_header('Content-Length',str(4*1024*1024+1));self.end_headers();return
   else:self.send_response(200);payload=b'<?xml version="1.0"?><pcoip-client version="2.2"><hello-resp><next-authentication><authentication-methods><method>AUTHENTICATE_VIA_PASSWORD</method></authentication-methods></next-authentication></hello-resp></pcoip-client>'
   if state['mode']=='chunked':
    self.send_header('Transfer-Encoding','chunked');self.end_headers()
    for offset in range(0,len(payload),17):
     chunk=payload[offset:offset+17];self.wfile.write(f'{len(chunk):x}\r\n'.encode()+chunk+b'\r\n')
    self.wfile.write(b'0\r\n\r\n')
   elif state['mode']=='ambiguous':
    self.send_header('Content-Length',str(len(payload)));self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
   else:
    self.send_header('Content-Length',str(len(payload)));self.send_header('Content-Type','text/xml');self.end_headers();self.wfile.write(payload)
 server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);server.socket=ctx.wrap_socket(server.socket,server_side=True);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();url=f'https://127.0.0.1:{server.server_port}'
 def run(mode,trust=True):
  state['mode']=mode;args=[str(binary),'hello','--server',url]
  if trust:args+=['--ca',str(cert)]
  return subprocess.run(args,capture_output=True,text=True,timeout=15)
 r=run('normal');assert r.returncode==0,(r.stdout,r.stderr);assert 'AUTHENTICATE_VIA_PASSWORD' in r.stdout;checks.append('trusted HTTPS hello succeeds')
 req=state['requests'][0];assert req['path']=='/pcoip-broker/xml';assert req['root']=='pcoip-client';assert req['content_type']=='text/xml; charset=UTF-8';assert req['user_agent']=='Mozilla/4.0 (compatible; MSIE 6.0)';checks.append('request endpoint, XML envelope and recovered HTTP headers match')
 r=run('normal',False);assert r.returncode!=0;checks.append('untrusted TLS certificate rejected')
 r=run('redirect');assert r.returncode!=0 and 'redirect' in r.stderr;checks.append('redirect rejected')
 r=run('oversized');assert r.returncode!=0 and 'size limit' in r.stderr;checks.append('oversized HTTP response rejected')
 r=run('chunked');assert r.returncode==0,(r.stdout,r.stderr);checks.append('fragmented chunked response succeeds')
 r=run('ambiguous');assert r.returncode!=0 and 'ambiguous' in r.stderr;checks.append('ambiguous HTTP framing rejected')
 server.shutdown();server.server_close();thread.join()
args.report.parent.mkdir(parents=True,exist_ok=True)
args.report.write_text(json.dumps({'checks':checks,'scope':'Local HTTPS fixture only; not a real PCoIP server'},indent=2)+'\n')
print('\n'.join(checks))
