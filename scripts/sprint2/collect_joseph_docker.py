"""Collect actual isolated Docker lifecycle evidence without exposing environment secrets."""
import json
import os
import subprocess
import time
from pathlib import Path
import httpx
ROOT=Path(__file__).resolve().parents[2]
LOGS=ROOT/'evidence/sprint2/joseph/logs'


def run(name,args):
    result=subprocess.run(args,cwd=ROOT,capture_output=True,text=True)
    text='$ '+' '.join(args)+'\n'+result.stdout+result.stderr
    private=json.loads((ROOT/'data/joseph-newman-private.environment.json').read_text())
    for value in private['values']:
        if value.get('value') and any(k in value['key'] for k in ('password','token','key')):text=text.replace(value['value'],'[REDACTED]')
    (LOGS/(name+'.txt')).write_text(text)
    if result.returncode:raise RuntimeError(text[-1000:])
    return text


def main():
    for n,folder in [(7,'vulnerability_management'),(8,'notification_management'),(9,'playbook_management')]:
        run(f'jd-js{n}-make-docker-build',['make','-C','services/'+folder,'docker-build'])
    run('jd-images',['docker','images','--filter','reference=team435l/*','--format','table {{.Repository}}\t{{.Tag}}\t{{.Size}}'])
    run('jd-compose-ps',['docker','compose','ps'])
    run('jd-network',['docker','network','inspect','joseph-security-sprint2-net','--format','Name={{.Name}} Driver={{.Driver}} Scope={{.Scope}} Containers={{len .Containers}}'])
    run('jd-volume',['docker','volume','inspect','joseph-security-sprint2-data'])
    safe=['DATABASE_PATH','DATABASE_BUSY_TIMEOUT','SERVICE_PORT','NOTIFY_PROVIDER_URL','NOTIFY_PROVIDER_MIN_SEVERITY','NOTIFY_PROVIDER_MAX_ATTEMPTS']
    run('jd-environment',['docker','compose','exec','-T','notifications','python','-c',
         'import os; print("\\n".join(k+"="+os.environ.get(k,"<unset>") for k in '+repr(safe)+'))'])
    run('jd-worker-logs',['docker','compose','logs','--tail','18','worker'])
    run('jd-notification-logs',['docker','compose','logs','--tail','18','notifications'])
    run('jd-stop',['docker','compose','stop','vulnerabilities'])
    run('jd-start',['docker','compose','start','vulnerabilities'])
    run('jd-restart',['docker','compose','restart','vulnerabilities'])
    env={v['key']:v['value'] for v in json.loads((ROOT/'data/joseph-newman-private.environment.json').read_text())['values']}
    auth=httpx.post(env['identity_url']+'/users/login',json={'username':'admin','password':env['admin_password']}).json()['access_token']
    headers={'Authorization':'Bearer '+auth}
    url=env['vulnerabilities_url']+'/v2/vulnerabilities'
    for _ in range(30):
        try:
            response=httpx.get(url,headers=headers);response.raise_for_status();break
        except httpx.HTTPError:time.sleep(.5)
    before=response.json()['pagination']['total']
    run('jd-remove-container',['docker','compose','rm','--stop','--force','vulnerabilities'])
    run('jd-recreate-container',['docker','compose','up','-d','--no-deps','vulnerabilities'])
    for _ in range(40):
        try:
            response=httpx.get(url,headers=headers);response.raise_for_status();break
        except httpx.HTTPError:time.sleep(.5)
    after=response.json()['pagination']['total']
    assert before==after and before>0
    (LOGS/'jd-persistence.txt').write_text('Actual HTTP count before and after container removal\n'
        +'GET '+url+'\nNamed volume: joseph-security-sprint2-data\n'
        +f'Before container removal: {before} vulnerabilities\nAfter recreation: {after} vulnerabilities\n'
        +'PASS: committed data survived removal of the service container. The volume was retained.\n')
    run('jd-final-health',['docker','compose','ps'])
    print('Docker build, image, network, volume, configuration, lifecycle and persistence checks passed.')

if __name__=='__main__':main()
