"""Run Joseph's real Docker/Newman demos and export sanitized exchanges and replay logs.

Private tokens, role passwords and the mock-provider key remain under ignored data/.
Only the isolated deployment created for Joseph is modified. No team branches are pushed.
"""
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
COLLECTION=ROOT/'postman/Joseph-Sprint2-Services-7-8-9.postman_collection.json'
PRIVATE=ROOT/'data/joseph-newman-private.environment.json'
OUTPUT=ROOT/'evidence/sprint2/joseph'


def run_folder(name, authenticate=True):
    col=json.loads(COLLECTION.read_text())
    folders={f['name']:f for f in col['item']}
    col['item']=([folders['0 Authentication']] if authenticate else [])+[folders[name]]
    slug=name.split()[0]
    selected=ROOT/'data'/f'joseph-selection-{slug}.json';selected.write_text(json.dumps(col))
    raw=ROOT/'data'/f'joseph-newman-{slug}-raw.json'
    proc=subprocess.run(['npx','--no-install','newman','run',str(selected),'-e',str(PRIVATE),
                         '--export-environment',str(PRIVATE),'--reporters','cli,json','--reporter-json-export',str(raw),
                         '--color','off','--disable-unicode'],cwd=ROOT,capture_output=True,text=True)
    private=json.loads(PRIVATE.read_text())
    secrets=[x['value'] for x in private['values'] if x.get('value') and ('password' in x['key'] or 'token' in x['key'] or 'key' in x['key'])]
    log=proc.stdout+proc.stderr
    for secret in secrets:log=log.replace(secret,'[REDACTED]')
    (OUTPUT/'logs'/f'newman-{slug}.txt').write_text(log)
    if not raw.exists():raise RuntimeError(log[-2000:])
    data=json.loads(raw.read_text())
    exchanges=[]
    for e in data['run']['executions']:
        if e['item']['name'].startswith('Login'):continue
        request=e['request'];response=e.get('response')
        url=request['url']
        if isinstance(url,dict):
            url=url.get('raw') or url.get('protocol','http')+'://'+'.'.join(url.get('host',[]))+(':'+str(url['port']) if url.get('port') else '')+'/'+ '/'.join(url.get('path',[]))+('?'+'&'.join(x['key']+'='+str(x.get('value','')) for x in url.get('query',[])) if url.get('query') else '')
        body=request.get('body',{}).get('raw','')
        text=bytes(response.get('stream',{}).get('data',[])).decode(errors='replace') if response else ''
        headers={h['key']:h['value'] for h in response.get('header',[]) if h['key'].lower() in
                 ('api-version','deprecation','sunset','link','retry-after','x-request-id')} if response else {}
        record={'name':e['item']['name'],'method':request['method'],'url':url,'request_body':body,
                'status':response['code'] if response else None,'response_headers':headers,'response_body':text,
                'assertions':[{'name':a['assertion'],'passed':'error' not in a} for a in e.get('assertions',[])]}
        encoded=json.dumps(record)
        if any(secret in encoded for secret in secrets):raise RuntimeError('Secret would enter public evidence')
        exchanges.append(record)
    result={'folder':name,'tool':'Newman 6.2.3 executing the Postman collection over Docker HTTP',
            'captured_at':datetime.now(timezone.utc).isoformat(),'stats':data['run']['stats'],'exchanges':exchanges}
    (OUTPUT/f'newman-{slug}.json').write_text(json.dumps(result,indent=2))
    print(f'{name}: {len(exchanges)} public exchanges; assertions {data["run"]["stats"]["assertions"]}',flush=True)
    if proc.returncode:raise RuntimeError('Newman failed: '+name+'; inspect '+str(OUTPUT/'logs'/f'newman-{slug}.txt'))
    return result


def recreate_notifications(key):
    env=os.environ|{'NOTIFY_PROVIDER_API_KEY':key}
    p=subprocess.run(['docker','compose','up','-d','--no-deps','notifications'],cwd=ROOT,env=env,capture_output=True,text=True)
    if p.returncode:raise RuntimeError(p.stderr)
    import httpx
    for _ in range(40):
        try:
            if httpx.get('http://127.0.0.1:18008/Joseph-Awaida/health',timeout=1).status_code==200:return
        except httpx.HTTPError:pass
        time.sleep(.5)
    raise RuntimeError('Notification container not ready')


def main():
    os.chdir(ROOT);OUTPUT.mkdir(parents=True,exist_ok=True);(OUTPUT/'logs').mkdir(exist_ok=True)
    for name in ['1 Service 7 status codes','2 Service 8 status codes','3 Service 9 status codes','4 API versioning','5 Provider']:
        run_folder(name)
    print('Waiting 31 seconds for the actual provider retry backoff.',flush=True);time.sleep(31)
    run_folder('5b Provider recovery')
    key=next(x['value'] for x in json.loads(PRIVATE.read_text())['values'] if x['key']=='provider_api_key')
    try:
        recreate_notifications('wrong-demo-provider-key');run_folder('5c Provider wrong key')
        recreate_notifications('');run_folder('5d Provider unconfigured')
    finally:recreate_notifications(key)
    run_folder('6 Workflow setup');print('Waiting 62 seconds for actual workflow staleness.',flush=True);time.sleep(62)
    run_folder('6b Workflow alerts');print('Waiting 62 seconds for the progressed action to stall.',flush=True);time.sleep(62)
    run_folder('6c Workflow restall');run_folder('7 Internal server errors')
    locker=subprocess.Popen(['docker','compose','exec','-T','identity','python','-','20'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    locker.stdin.write((ROOT/'scripts/sprint2/hold_database_lock.py').read_bytes());locker.stdin.close()
    line=locker.stdout.readline().decode()
    if 'lock acquired' not in line.lower():raise RuntimeError(line)
    try:run_folder('8 Database unavailable',authenticate=False)
    finally:locker.wait()
    results=[json.loads(p.read_text()) for p in sorted(OUTPUT.glob('newman-*.json')) if p.stem!='newman-summary']
    summary={'runs':len(results),'requests':sum(r['stats']['requests']['total'] for r in results),
             'assertions':sum(r['stats']['assertions']['total'] for r in results),
             'failed_assertions':sum(r['stats']['assertions']['failed'] for r in results),
             'note':'Counts include repeated real logins per folder; public exchanges omit all login secrets.'}
    (OUTPUT/'newman-summary.json').write_text(json.dumps(summary,indent=2));print(summary)

if __name__=='__main__':main()
