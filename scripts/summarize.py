from pathlib import Path
import subprocess,json,hashlib
root=Path(__file__).resolve().parents[1]; analysis=root/'analysis'; totals={}; all_rows=[]
for folder in sorted((analysis/'decompiled').iterdir()):
 if not (folder/'decompiled.tsv').exists(): continue
 component=folder.name; rows=[line.split('\t',3) for line in (folder/'decompiled.tsv').read_text().splitlines()]; totals[component]=sum(r[1]=='true' for r in rows)
 demangled=subprocess.run(['c++filt'],input='\n'.join(r[3][1:] if r[3].startswith('_') else r[3] for r in rows),capture_output=True,text=True,check=True).stdout.splitlines()
 lines=['# '+component.capitalize()+' ARM64 pseudocode','', '| Address | Result | Function |','|---|---|---|']
 for row,name in zip(rows,demangled):
  addr,ok,filename,raw=row; assert (folder/filename).is_file();lines.append(f'| `0x{addr}` | {ok} | [{name}]({filename}) |');all_rows.append(dict(component=component,address='0x'+addr,symbol=raw,demangled=name,file=str((folder/filename).relative_to(root)),completed=ok=='true',sha256=hashlib.sha256((folder/filename).read_bytes()).hexdigest()))
 (folder/'README.md').write_text('\n'.join(lines)+'\n')
(analysis/'decompilation-manifest.json').write_text(json.dumps(all_rows,indent=2)+'\n')
print(totals, 'exports',sum(totals.values()), 'unique component/address pairs',len({('broker' if x['component'].startswith('broker') else 'core',x['address']) for x in all_rows}))
