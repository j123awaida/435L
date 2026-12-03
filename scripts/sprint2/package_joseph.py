"""Package only Joseph's reviewed Sprint II changes for teammate handoff."""
import hashlib
import json
import subprocess
import zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
BASE='e4f48575cbf594935301cd5e7adc88ebb72f84bf'


def main():
    names=subprocess.check_output(['git','diff','--name-only','--diff-filter=ACM',BASE,'HEAD'],cwd=ROOT,text=True).splitlines()
    names.append('scripts/sprint2/package_joseph.py')
    names=sorted(set(names)-{'docs/sprint2/JOSEPH-SPRINT2-PLAN.md'})
    assert 'docs/sprint2/Joseph-Awaida-Sprint2-Sections.docx' in names
    assert len([n for n in names if n.endswith('.png')])==126
    prefix='Joseph-Awaida-Sprint2-Handoff/'
    path=ROOT/'Joseph-Awaida-Sprint2-Handoff.zip'
    with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED) as archive:
        manifest={}
        for name in names:
            assert not any(p in ('data','.env','.venv','.git','__pycache__') for p in Path(name).parts)
            content=(ROOT/name).read_bytes();manifest[name]=hashlib.sha256(content).hexdigest()
            archive.writestr(prefix+name,content)
        archive.writestr(prefix+'HANDOFF-MANIFEST.json',json.dumps({'baseline':BASE,'commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'files':manifest},indent=2))
    with zipfile.ZipFile(path) as archive:assert archive.testzip() is None
    print(f'{path.name}: {len(names)+1} files; {path.stat().st_size:,} bytes; integrity verified.')
    print('SHA256 '+hashlib.sha256(path.read_bytes()).hexdigest())

if __name__=='__main__':main()
