"""Validate Joseph's Sprint II handoff against generated results and public evidence."""
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from docx import Document
from PIL import Image
ROOT=Path(__file__).resolve().parents[2]
E=ROOT/'evidence/sprint2/joseph'


def main():
    doc=Document(ROOT/'docs/sprint2/Joseph-Awaida-Sprint2-Sections.docx')
    captions=[p.text for p in doc.paragraphs if p.text.startswith('Figure ')]
    jobs=json.loads((E/'capture-jobs.json').read_text())
    assert len(captions)==len(jobs)==126
    assert [int(re.match(r'Figure (\d+):',c).group(1)) for c in captions]==list(range(1,len(jobs)+1))
    assert all('Joseph Awaida - Service ' in c for c in captions)
    assert not any('[Missing screenshot' in p.text for p in doc.paragraphs)
    expected=['Sprint II overview','PyBuilder and Makefile','Pytest','Docker','Profiling','HTTP status codes','Enhancements','Limitations and lessons learned']
    assert [p.text for p in doc.paragraphs if p.style.name=='Heading 1']==expected
    for job in jobs:
        with Image.open(ROOT/job['file']) as im:im.verify()
    results={}
    for profile in ('vulnerabilities','notifications','playbooks'):
        before=json.loads((ROOT/f'evidence/sprint2/profiling/{profile}/before/summary.json').read_text())
        after=json.loads((ROOT/f'evidence/sprint2/profiling/{profile}/after/summary.json').read_text())
        assert before['environment']['dataset']==after['environment']['dataset']
        assert before['environment']['seed']==after['environment']['seed']==435
        assert len(before['workload_seconds']['runs'])==len(after['workload_seconds']['runs'])==5
        for label in ('before','after'):
            for filename in ('cprofile.prof','cprofile_tottime.txt','cprofile_cumulative.txt','line_profile.txt','memory_profile.txt'):
                assert (ROOT/f'evidence/sprint2/profiling/{profile}/{label}/{filename}').stat().st_size>0
        results[profile]={'before_seconds':before['workload_seconds']['median'],'after_seconds':after['workload_seconds']['median']}
    for name in ('team-regression','all-service-suites','regression'):
        root=ET.parse(E/(name+'.xml')).getroot();suites=[root] if root.tag=='testsuite' else root.findall('testsuite')
        assert sum(int(s.get('failures',0))+int(s.get('errors',0)) for s in suites)==0
        results[name]=sum(int(s.get('tests',0)) for s in suites)
    codes={7:set(),8:set(),9:set()}
    for path in E.glob('newman-*.json'):
        data=json.loads(path.read_text())
        if 'exchanges' not in data:continue
        for exchange in data['exchanges']:
            url=exchange['url']
            for service in (7,8,9):
                if f':1800{service}/' in url:codes[service].add(exchange['status'])
            assert all(a['passed'] for a in exchange['assertions'])
    for service,statuses in codes.items():assert {201,400,401,403,404,409,500,503}<=statuses,(service,statuses)
    summary=json.loads((E/'newman-summary.json').read_text());assert summary['failed_assertions']==0
    results['newman']=summary
    # Scan only public deliverables. Actual secrets remain in ignored data/ and .env.
    env=json.loads((ROOT/'data/joseph-newman-private.environment.json').read_text())
    secrets=[v['value'].encode() for v in env['values'] if v.get('value') and any(k in v['key'] for k in ('password','token','key'))]
    for directory in [E,ROOT/'evidence/sprint2/screenshots/joseph',ROOT/'postman',ROOT/'scripts/sprint2']:
        for path in directory.rglob('*'):
            if not path.is_file() or '__pycache__' in path.parts:continue
            assert not any(value in path.read_bytes() for value in secrets),'Private secret in '+str(path)
    results['figures']=len(captions);results['required_status_codes_per_service']='passed';results['public_secret_scan']='passed'
    (E/'handoff-validation.json').write_text(json.dumps(results,indent=2))
    print(json.dumps(results,indent=2))

if __name__=='__main__':main()
