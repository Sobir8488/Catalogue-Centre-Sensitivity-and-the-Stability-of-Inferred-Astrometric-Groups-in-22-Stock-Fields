from pathlib import Path
import csv, hashlib, zipfile, io
r=Path(__file__).resolve().parent
sha=lambda b:hashlib.sha256(b).hexdigest()
rows=list(csv.DictReader((r/'MANIFEST_SHA256.csv').open(encoding='utf-8')))
assert len(rows)==len({x['path'] for x in rows})
for x in rows:
 b=(r/x['path']).read_bytes(); assert len(b)==int(x['bytes']) and sha(b)==x['sha256'],x['path']
assert {p.relative_to(r).as_posix() for p in r.rglob('*') if p.is_file()}=={x['path'] for x in rows}|{'MANIFEST_SHA256.csv'}
n=0
for p in sorted((r/'archives').glob('*.zip')):
 with zipfile.ZipFile(p) as z:
  m=list(csv.DictReader(io.StringIO(z.read('MANIFEST_SHA256.csv').decode('utf-8-sig')))); names=[x.get('path') or x.get('file') for x in m]; assert len(names)==len(set(names)) and set(names)==set(z.namelist())-{'MANIFEST_SHA256.csv'} and z.testzip() is None
  for x,k in zip(m,names):
   b=z.read(k); assert sha(b)==x['sha256'].lower(),k
   if x.get('bytes'): assert len(b)==int(x['bytes']),k
  n+=len(m)
print(f'PACKAGE_MANIFEST={len(rows)}/{len(rows)}_PASS; ARCHIVE_MANIFEST_ROWS={n}/{n}_PASS')
