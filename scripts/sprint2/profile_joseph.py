"""Deterministic Services 7–9 workloads, isolated from the live demo database."""
import random
from datetime import datetime, timezone
from app import db

ADMIN = {'Authorization': 'Bearer profiling-admin'}
ROWS = {
    'vulnerabilities': {'assets': 500, 'vulnerabilities': 20_000},
    'notifications': {'users': 50, 'notifications': 50_000},
    'playbooks': {'playbooks': 2_000, 'actions': 20_000, 'action_history': 20_000},
}
STAMP = '2026-09-01T00:00:00+00:00'


def seed(service):
    rng = random.Random(435)
    with db.connect() as conn:
        if service == 'vulnerabilities':
            conn.executemany('INSERT INTO assets(id,name,owner_id) VALUES(?,?,?)',
                             [(n, f'Asset {n}', 1) for n in range(1, 501)])
            conn.executemany('INSERT INTO vulnerabilities(title,description,cve_identifier,cvss_score,severity,'
                             'asset_id,discovery_source,created_at) VALUES(?,?,?,?,?,?,?,?)',
                             [(f'Vulnerability {n}', 'Fixed profiling record', f'CVE-2026-{10000+n}',
                               8.0, ['Low','Medium','High','Critical'][n % 4], rng.randrange(1,501),
                               'Controlled profile', STAMP) for n in range(20_000)])
        elif service == 'notifications':
            conn.executemany('INSERT INTO users(id,full_name,username,password_hash,role) VALUES(?,?,?,?,?)',
                             [(n,f'User {n}',f'user{n}','unused$unused','employee') for n in range(5,51)])
            conn.executemany('INSERT INTO notifications(user_id,title,message,notification_type,severity,created_at) '
                             'VALUES(?,?,?,?,?,?)',
                             [(n%50+1,f'Notification {n}','Fixed profiling record','Security Alert',
                               ['Low','Medium','High','Critical'][n%4],STAMP) for n in range(50_000)])
        else:
            conn.executemany('INSERT INTO playbooks(id,name,description,incident_category,severity,created_by,created_at) '
                             'VALUES(?,?,?,?,?,?,?)',[(n,f'Playbook {n}','Fixed profile','Malware','High',1,STAMP)
                                                     for n in range(1,2001)])
            conn.executemany('INSERT INTO actions(id,playbook_id,description,step_number,status,assigned_user_id) '
                             'VALUES(?,?,?,?,?,?)',[(n,(n-1)//10+1,f'Action {n}',(n-1)%10+1,
                             'Pending' if n%10==1 else 'Completed',2) for n in range(1,20_001)])
            conn.executemany('INSERT INTO action_history(action_id,playbook_id,actor_id,new_status,assigned_user_id,'
                             'recorded_at) VALUES(?,?,?,?,?,?)',[(n,(n-1)//10+1,1,
                             'Pending' if n%10==1 else 'Completed',2,STAMP) for n in range(1,20_001)])


def expect(response):
    assert response.status_code == 200, response.text
    return response.json()


def vulnerabilities(client):
    url='/Joseph-Awaida/vulnerabilities'
    for severity in ['Low','Medium','High','Critical']*3:
        expect(client.get(url+'/search',params={'severity':severity,'limit':100,'offset':100},headers=ADMIN))
    for n in (1,100,500,1000):
        expect(client.get(f'{url}/{n}',headers=ADMIN))


def notifications(client):
    url='/Joseph-Awaida/notifications'
    for n in range(1,13):
        expect(client.get(f'{url}/user/{n}',params={'limit':100,'offset':100},headers=ADMIN))
    for severity in ('High','Critical'):
        expect(client.get(url+'/search',params={'severity':severity,'limit':100,'offset':100},headers=ADMIN))


def playbooks(client):
    from app import workflow_alerts
    for n in range(1,2000,50):
        expect(client.get(f'/Joseph-Awaida/playbooks/{n}',headers=ADMIN))
    # Fixed clock is less than the 60-minute threshold: queries execute, but no random outbox IDs
    # or growing alert data distort repetitions. Production uses the real clock.
    result=workflow_alerts.scan(at=datetime(2026,9,1,0,30,tzinfo=timezone.utc))
    assert result['stalled']==0 and result['alerted']==0


def prepare(service, inline):
    from app import vulnerabilities as v, notifications as n, playbooks as p, workflow_alerts
    mapping={
        'vulnerabilities':(v.app,vulnerabilities,[v.search,v.all_records],[v.search]),
        'notifications':(n.app,notifications,[n.by_user,n.search],[n.by_user]),
        'playbooks':(p.app,playbooks,[p.retrieve,workflow_alerts.scan],[p.retrieve]),
    }
    app,workload,lines,memory=mapping[service]
    return inline(app),workload,lines,memory
