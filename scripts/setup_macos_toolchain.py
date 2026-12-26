from pathlib import Path
import urllib.request,hashlib,tarfile,concurrent.futures
root=Path(__file__).resolve().parents[1]/'tools'
root.mkdir(parents=True,exist_ok=True)
sdk_url='https://github.com/joseluisq/macosx-sdks/releases/download/14.5/'
sdk_sum=urllib.request.urlopen(sdk_url+'sha256sum.txt',timeout=30).read().decode().split()[0]
items=[('zig-linux-x86_64-0.13.0.tar.xz','https://ziglang.org/download/0.13.0/zig-linux-x86_64-0.13.0.tar.xz','d45312e61ebcc48032b77bc4cf7fd6915c11fa16e4aad116b66c9468211230ea'),('MacOSX14.5.sdk.tar.xz',sdk_url+'MacOSX14.5.sdk.tar.xz',sdk_sum)]
def fetch(item):
 name,url,sha=item;p=root/name
 if not p.exists():
  with urllib.request.urlopen(url,timeout=120) as r,p.open('wb') as f:
   while chunk:=r.read(1024*1024):f.write(chunk)
 if hashlib.sha256(p.read_bytes()).hexdigest()!=sha:raise ValueError('Checksum mismatch '+name)
 with tarfile.open(p) as t:t.extractall(root,filter='data')
 return name+' verified and extracted'
with concurrent.futures.ThreadPoolExecutor(2) as pool:
 for result in pool.map(fetch,items):print(result,flush=True)
