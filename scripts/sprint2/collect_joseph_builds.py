"""Capture real make/build outputs and preserve generated reports before cleaning each service."""
import json
import shutil
import subprocess
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'evidence/sprint2/joseph'
SERVICES={7:('vulnerability_management','vulnerabilities'),8:('notification_management','notifications'),9:('playbook_management','playbooks')}


def run(number,service):
    folder,profile=service;cwd=ROOT/'services'/folder
    logs=OUT/'logs';logs.mkdir(parents=True,exist_ok=True)
    artifacts=OUT/'artifacts'/profile;artifacts.mkdir(parents=True,exist_ok=True)
    reports=ROOT/'evidence/sprint2/reports'/profile;reports.mkdir(parents=True,exist_ok=True)
    for name in ('pytest.xml','coverage.xml','pytest.log'):
        shutil.copy2(cwd/'target/reports'/name,reports/name)
    lines=['Generated distribution files and actual archive members']
    import zipfile
    for wheel in (cwd/'target/dist').rglob('*.whl'):
        shutil.copy2(wheel,artifacts/wheel.name)
        lines.append(str(wheel.relative_to(ROOT)))
        with zipfile.ZipFile(wheel) as z:
            lines.extend(z.namelist())
            for name in z.namelist():
                if name.endswith('/METADATA'):lines.extend(z.read(name).decode().splitlines()[:12])
    if not list(artifacts.glob('*.whl')):raise RuntimeError('No generated wheel')
    lines.append('\nGenerated test and coverage XML files:')
    import xml.etree.ElementTree as ET
    for name in ('pytest.xml','coverage.xml'):
        root=ET.parse(reports/name).getroot()
        lines.append(name+': '+json.dumps(root.attrib))
        if name=='pytest.xml':lines.extend('testsuite: '+json.dumps(x.attrib) for x in root.findall('testsuite'))
    (logs/f'js{number}-build-artifacts.txt').write_text('\n'.join(lines))
    for target in ('help','test','coverage','clean'):
        p=subprocess.run(['make',target],cwd=cwd,capture_output=True,text=True)
        text=p.stdout+p.stderr
        if target=='clean':text+='\nRemaining service entries after clean:\n'+'\n'.join(sorted(x.name for x in cwd.iterdir()))+'\n'
        (logs/f'js{number}-make-{target}.txt').write_text(text)
        if p.returncode:raise RuntimeError(text)
    print(f'Service {number}: make help/test/coverage/clean passed; wheel and generated XML preserved.',flush=True)

if __name__=='__main__':
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=3) as pool:list(pool.map(lambda item:run(*item),SERVICES.items()))
