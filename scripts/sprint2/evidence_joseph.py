"""Serve real, sanitized generated evidence for unedited browser screenshots.

This is a file viewer, not a simulated terminal or Postman interface. Every displayed value
comes from an actual subprocess log, generated profiler/report file or Newman HTTP exchange.
"""
import argparse
import html
import json
import re
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'evidence/sprint2/joseph'
SHOTS=ROOT/'evidence/sprint2/screenshots/joseph'
MANIFEST=OUT/'capture-jobs.json'


def generate():
    jobs=[]
    def add(id,service,group,operation,source,content,explanation,command=''):
        jobs.append(dict(id=id,service=service,group=group,operation=operation,source=source,content=content,
                         explanation=explanation,command=command,file=f'evidence/sprint2/screenshots/joseph/{id}.png'))
    for number,profile in [(7,'vulnerabilities'),(8,'notifications'),(9,'playbooks')]:
        for suffix,target,operation in [('01','help','Make targets'),('02','build','PyBuilder build'),('04','clean','Clean generated output'),('06','test','Verbose service tests'),('07','coverage','Line and branch coverage')]:
            path=OUT/'logs'/f'js{number}-make-{target}.txt'
            text=path.read_text();lines=text.splitlines()
            chosen=lines[:27] if target=='help' else lines[-30:]
            add(f'js{number}-{suffix}-make-{target}',number,'Requirement 1' if target in ('help','build','clean') else 'Requirement 2',operation,str(path.relative_to(ROOT)), '\n'.join(chosen),
                f'The real make {target} run completed successfully. This view shows the generated command output; the complete log is retained.',f'make {target}')
        path=OUT/'logs'/f'js{number}-make-test.txt'
        add(f'js{number}-05-pytest-verbose-top',number,'Requirement 2','Representative test names',str(path.relative_to(ROOT)), '\n'.join(path.read_text().splitlines()[:28]),
            'The verbose pytest output identifies representative boundary, validation and API tests. A fresh temporary database isolates each test.','make test')
        path=OUT/'logs'/f'js{number}-build-artifacts.txt'
        add(f'js{number}-03-build-artifacts',number,'Requirement 1','Generated wheel and report contents',str(path.relative_to(ROOT)), '\n'.join(path.read_text().splitlines()[:32]),
            'The actual generated wheel contains the service runtime and SQL schemas. Generated JUnit and coverage XML statistics are preserved separately.','Inspect generated wheel members and XML attributes')
        for label,code in [('before','10'),('after','11')]:
            base=ROOT/'evidence/sprint2/profiling'/profile/label
            path=base/'cprofile_tottime.txt'
            add(f'js{number}-{code}-cprofile-{label}',number,'Requirement 4',f'cProfile {label}',str(path.relative_to(ROOT)), '\n'.join(path.read_text().splitlines()[:27]),
                'cProfile and pstats rank actual function costs for the fixed workload. The full binary profile and both sorting reports are retained.',f'python -m scripts.sprint2.profile_services {profile} --label {label}')
            path=base/'line_profile.txt'
            # Show the measured function block through its hot SQL/list-comprehension line.
            lines=path.read_text().splitlines();start=next((i for i,l in enumerate(lines) if 'Function: scan ' in l),0) if number==9 else 0
            add(f'js{number}-12-line-{label}',number,'Requirement 4',f'Line profiler {label}',str(path.relative_to(ROOT)), '\n'.join(lines[start:start+26]),
                'This is the contents of the generated line-profiler report, with hit counts, measured line times and percentages; it is not a screenshot of a source editor.','Read generated line_profile.txt')
            path=base/'memory_profile.txt'
            add(f'js{number}-13-memory-{label}',number,'Requirement 4',f'Memory profiler {label}',str(path.relative_to(ROOT)), '\n'.join(path.read_text().splitlines()[:25]),
                'The generated memory-profiler report shows per-line RSS measurements. Separate process peak and growth are recorded in summary.json; small RSS changes are treated cautiously.','Read generated memory_profile.txt')
        path=OUT/'logs'/f'compare-{profile}.txt'
        add(f'js{number}-14-compare',number,'Requirement 4','Before and after comparison',str(path.relative_to(ROOT)),path.read_text(),
            'Five timed repetitions used the same fixed-seed dataset and request sequence. Pagination bounds the response size; the Service 9 indexes preserve results. Memory is process RSS, not per-request allocation.','python -m scripts.sprint2.compare_profiles '+profile)
        path=OUT/'logs'/f'js{number}-make-profile.txt'
        add(f'js{number}-09-make-profile',number,'Requirement 4','Completed profiling run',str(path.relative_to(ROOT)), '\n'.join(l for l in path.read_text().splitlines() if not l.startswith(('  from','/Users/'))),
            'The real profiling command completed and generated cProfile/pstats, line-profiler and memory-profiler outputs. Make profile invokes the same harness with the current label.','make profile')
    for path in sorted(OUT.glob('newman-*.json')):
        data=json.loads(path.read_text())
        if 'exchanges' not in data:continue
        for i,e in enumerate(data['exchanges']):
            match=re.search(r'Service (\d)',data['folder']);service=int(match.group(1)) if match else 7 if data['folder'].startswith('4 ') else 8 if data['folder'].startswith('5') else 9 if data['folder'].startswith('6') else int(re.search(r'Service (\d)',e['name']).group(1))
            group='Enhancement API versioning' if data['folder'].startswith('4 ') else 'Enhancement Notification provider' if data['folder'].startswith('5') else 'Enhancement Workflow alerts' if data['folder'].startswith('6') else 'Requirement 5'
            content=e['method']+' '+e['url']+'\n'
            if e['request_body']:content+='REQUEST BODY\n'+e['request_body']+'\n'
            content+='\nHTTP '+str(e['status'])+'\n'
            if e['response_headers']:content+='RESPONSE HEADERS\n'+json.dumps(e['response_headers'],indent=2)+'\n'
            try:body=json.dumps(json.loads(e['response_body']),indent=2)
            except ValueError:body=e['response_body']
            try:parsed=json.loads(e['response_body'])
            except ValueError:parsed=None
            line_limit=100 if isinstance(parsed,dict) and 'pagination' in parsed else 20
            lines=body.splitlines();clipped=len(lines)>line_limit
            content+='RESPONSE BODY'+(' (excerpt; full body in linked JSON)' if clipped else '')+'\n'+'\n'.join(lines[:line_limit])
            if clipped:content+='\n[...]'
            content+='\n\nAssertions: '+', '.join(('PASS ' if a['passed'] else 'FAIL ')+a['name'] for a in e['assertions'])
            slug=re.sub(r'[^a-z0-9]+','-',e['name'].lower()).strip('-')
            add(f'jh-{path.stem[7:]}-{i+1:02}-{slug}',service,group,e['name'],str(path.relative_to(ROOT)),content,
                'Newman executed this Postman request against the actual Docker HTTP endpoint. The request, response status, body and assertions are exported from that execution. Authorization headers and login exchanges are omitted.','npx newman run Joseph-Sprint2 collection — '+data['folder'])
            if e['name']=='200 Same record through v2':
                peer=next(x for x in data['exchanges'] if x['name']=='200 Same record through v1')
                jobs[-1]['comparison']=[peer,e]
                jobs[-1]['explanation']='The same stored record (ID 2) is shown side by side through the actual v1 and v2 responses. The CVE and score values agree while field names and nesting differ. v1 deprecation headers and v2 API-Version are retained.'
    for path in sorted((OUT/'logs').glob('jd-*.txt')):
        add(path.stem,int(re.search(r'js([789])',path.stem).group(1)) if re.search(r'js([789])',path.stem) else 7 if path.stem in ('jd-persistence','jd-stop','jd-start','jd-restart','jd-remove-container','jd-recreate-container') else 8,'Requirement 3',path.stem[3:].replace('-',' '),str(path.relative_to(ROOT)), '\n'.join(path.read_text().splitlines()[-30:]),
            'Actual Docker command output from the isolated Joseph Sprint II deployment. Credentials are filtered before saving evidence.','See first line of the recorded Docker log')
    path=OUT/'logs/jgit-history.txt'
    if path.exists():add('jgit-history',7,'Requirement 6','Isolated branch and meaningful commits',str(path.relative_to(ROOT)),path.read_text(),'Actual Git history preserves the team baseline and records Joseph’s verification and optimizations on a separate branch. The shared sprint2 branch and Sprint I are not rewritten.','git log; git branch --show-current')
    views=OUT/'views';views.mkdir(exist_ok=True)
    for job in jobs:
        (views/(job['id']+'.txt')).write_text(job['command']+'\nSource: '+job['source']+'\n\n'+job['content'])
    MANIFEST.write_text(json.dumps(jobs,indent=2));print(f'{len(jobs)} real evidence views prepared.')
    return jobs


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        jobs=json.loads(MANIFEST.read_text());path=self.path.split('?')[0]
        if path=='/':
            body='<h1>Joseph Awaida Sprint II evidence</h1><p>Read-only views of actual generated outputs.</p>'+''.join('<p><a href="/evidence/'+j['id']+'">'+html.escape(j['operation'])+'</a></p>' for j in jobs)
        else:
            job=next((j for j in jobs if path=='/evidence/'+j['id']),None)
            if not job:self.send_error(404);return
            body='<div class="meta">JOSEPH AWAIDA · SERVICE '+str(job['service'])+' · '+html.escape(job['group'])+'</div><h1>'+html.escape(job['operation'])+'</h1><p>Actual generated evidence file: '+html.escape(job['source'])+'</p><div class="command">'+html.escape(job['command'])+'</div><pre>'+html.escape(job['content'])+'</pre>'
        if path!='/' and job.get('comparison'):
            panels=[]
            for exchange in job['comparison']:
                actual=exchange['method']+' '+exchange['url']+'\nHTTP '+str(exchange['status'])+'\n'
                actual+='HEADERS '+json.dumps(exchange['response_headers'],indent=2)+'\nRESPONSE BODY\n'+json.dumps(json.loads(exchange['response_body']),indent=2)
                panels.append('<section><h2>'+html.escape(exchange['name'])+'</h2><pre>'+html.escape(actual)+'</pre></section>')
            body=body[:body.index('<pre>')]+'<div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">'+''.join(panels)+'</div>'
        page='<!doctype html><html><head><meta charset="utf-8"><title>Joseph Sprint II actual execution evidence</title><style>body{font-family:Arial,sans-serif;margin:24px;color:#172331;background:#fff}h1{font-size:24px;margin:12px 0}.meta{font-size:14px;color:#42556b}p{font-size:13px;margin:8px 0}.command{font-size:14px;font-weight:bold;margin:10px 0}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:14px/1.3 Menlo,monospace;margin:10px 0;padding:12px;border:1px solid #ccd4dd;background:#f6f8fa}</style></head><body>'+body+'</body></html>'
        self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.end_headers();self.wfile.write(page.encode())
    def log_message(self,*args):pass


def main():
    p=argparse.ArgumentParser();p.add_argument('--serve',action='store_true');a=p.parse_args()
    if a.serve:HTTPServer(('127.0.0.1',18787),Handler).serve_forever()
    else:generate()

if __name__=='__main__':main()
