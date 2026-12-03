"""Generate Joseph's Sprint II Postman scenarios. Deployment conditions are explicit per folder."""
import json
from pathlib import Path
from scripts.sprint2.postman_sprint2 import item, folder, script, LOG_EXCHANGE, ROLES

OUT=Path('postman/Joseph-Sprint2-Services-7-8-9.postman_collection.json')
ENV=Path('postman/Joseph-Sprint2-Docker.postman_environment.json')
V={'title':'Sprint II vulnerability','description':'Controlled API demonstration','cve_identifier':'CVE-2026-98765',
   'cvss_score':9.8,'severity':'Critical','asset_id':1,'discovery_source':'Postman'}
N={'user_id':2,'title':'Sprint II critical alert','message':'Investigate the affected server',
   'notification_type':'Security Alert','severity':'Critical'}
P={'name':'Sprint II malware response','description':'Controlled ordered workflow','incident_category':'Malware','severity':'High'}


def save(key):return [f'pm.environment.set("{key}",pm.response.json().id);']
def req(name,method,path,status=200,body=None,token='admin',tests=(),headers=()):
    return item(name,method,path,name,status,body=body,token=token,tests=tests,headers=headers)
def create_v(name='201 Create vulnerability',key='vulnerability_id',body=None):
    return req(name,'POST','{{vulnerabilities_url}}/vulnerabilities',201,body or V,tests=save(key))
def create_n(name='201 Queue critical notification',key='notification_id',body=None,headers=()):
    return req(name,'POST','{{notifications_url}}/notifications',201,body or N,tests=save(key),headers=headers)
def create_p(name='201 Create playbook',key='playbook_id'):
    return req(name,'POST','{{playbooks_url}}/playbooks',201,P,tests=save(key))
def action(name,step,key,assigned=2):
    body={'description':f'Investigate step {step}','step_number':step}
    if assigned is not None:body['assigned_user_id']=assigned
    return req(name,'POST','{{playbooks_url}}/playbooks/{{playbook_id}}/actions',201,body,tests=save(key))
def dispatch(name='200 Dispatch due deliveries',tests=()):
    return req(name,'POST','{{notifications_url}}/notifications/deliveries/dispatch',tests=tests)
def deliveries(name='200 Inspect delivery status',tests=()):
    return req(name,'GET','{{notifications_url}}/notifications/{{notification_id}}/deliveries',tests=tests)
def mode(value):
    return req('200 Provider mode '+value,'PUT','{{provider_url}}/v1/mode',body={'mode':value},token=None,
               headers=[('Authorization','Bearer {{provider_api_key}}')])


def build():
    login=[]
    for role in ROLES:
        r=req('Login as '+role,'POST','{{identity_url}}/users/login',body={'username':role,'password':'{{'+role+'_password}}'},token=None,
              tests=[f'pm.environment.set("{role}_token","Bearer "+pm.response.json().access_token);'])
        login.append(r)
    login[0]['event'][0]['script']['exec'].append('pm.environment.set("run_id",pm.variables.replaceIn("{{$guid}}"));')
    s7=[create_v(),req('400 CVSS exceeds ten','POST','{{vulnerabilities_url}}/vulnerabilities',400,V|{'cvss_score':11}),
        req('401 Missing bearer token','GET','{{vulnerabilities_url}}/vulnerabilities',401,token=None),
        req('403 Employee cannot read vulnerabilities','GET','{{vulnerabilities_url}}/vulnerabilities',403,token='employee'),
        req('404 Vulnerability does not exist','GET','{{vulnerabilities_url}}/vulnerabilities/999999999',404),
        req('409 Cannot skip lifecycle step','PUT','{{vulnerabilities_url}}/vulnerabilities/{{vulnerability_id}}',409,{'status':'Closed'}),
        req('200 Bounded vulnerability search','GET','{{vulnerabilities_url}}/vulnerabilities/search?limit=1',tests=['pm.test("bounded",()=>pm.expect(pm.response.json().length).to.be.at.most(1));'])]
    h=[('Idempotency-Key','joseph-{{run_id}}')]
    s8=[create_n(headers=h),req('400 Invalid recipient','POST','{{notifications_url}}/notifications',400,N|{'user_id':0}),
        req('401 Missing bearer token','GET','{{notifications_url}}/notifications/user/2',401,token=None),
        req('403 Another user notification','GET','{{notifications_url}}/notifications/{{notification_id}}',403,token='employee'),
        req('404 Notification does not exist','GET','{{notifications_url}}/notifications/999999999',404),
        req('409 Idempotency payload conflict','POST','{{notifications_url}}/notifications',409,N|{'title':'Different payload'},headers=h),
        req('200 Bounded own notification page','GET','{{notifications_url}}/notifications/user/2?limit=1',token='analyst',
            tests=['pm.test("bounded own results",()=>pm.response.json().forEach(r=>pm.expect(r.user_id).to.eql(2)));'])]
    s9=[create_p(),action('201 Add unassigned first step',1,'action_1',None),action('201 Add assigned second step',2,'action_2'),
        req('400 Cannot start without assignee','PUT','{{playbooks_url}}/actions/{{action_1}}/status',400,{'status':'In Progress'}),
        req('401 Missing bearer token','GET','{{playbooks_url}}/playbooks',401,token=None),
        req('403 Employee cannot read playbooks','GET','{{playbooks_url}}/playbooks',403,token='employee'),
        req('404 Playbook does not exist','GET','{{playbooks_url}}/playbooks/999999999',404),
        req('409 Earlier response step incomplete','PUT','{{playbooks_url}}/actions/{{action_2}}/status',409,{'status':'In Progress'})]
    version=[create_v('201 Version one still accepts writes'),create_v('201 Second v1 record','second_vulnerability_id',V|{'cvss_score':7.1}),
        req('200 Same record through v1','GET','{{vulnerabilities_url}}/v1/vulnerabilities/{{vulnerability_id}}',tests=[
            'pm.test("deprecation headers",()=>{["Deprecation","Sunset","Link"].forEach(h=>pm.expect(pm.response.headers.has(h)).to.eql(true));});',
            'console.log("VERSION HEADERS "+JSON.stringify(["API-Version","Deprecation","Sunset","Link"].map(h=>[h,pm.response.headers.get(h)])));']),
        req('200 Same record through v2','GET','{{vulnerabilities_url}}/v2/vulnerabilities/{{vulnerability_id}}',tests=[
            'pm.test("v2 shape",()=>{const r=pm.response.json();pm.expect(r.data.cve).to.eql("CVE-2026-98765");pm.expect(r.data.cvss.risk_band).to.eql("critical");});']),
        req('200 v2 filtered sorted next page','GET','{{vulnerabilities_url}}/v2/vulnerabilities?cve=CVE-2026-98765&sort=-cvss&limit=1',tests=[
            'pm.test("next page",()=>{const r=pm.response.json();pm.expect(r.pagination.next).to.be.a("string");pm.expect(r.data).to.have.length(1);pm.environment.set("next_page",r.pagination.next);});']),
        req('200 Follow v2 next link','GET','{{next_page}}'),
        req('400 Invalid v2 sort','GET','{{vulnerabilities_url}}/v2/vulnerabilities?sort=unsafe',400)]
    provider=[mode('normal'),create_n(),dispatch(tests=['pm.test("delivered",()=>pm.expect(pm.response.json().delivered).to.be.above(0));']),
        deliveries(tests=['pm.test("message id",()=>{const d=pm.response.json()[0];pm.expect(d.status).to.eql("Delivered");pm.expect(d.provider_message_id).to.match(/^msg_/);});']),
        req('200 Provider received messages','GET','{{provider_url}}/v1/messages',token=None,headers=[('Authorization','Bearer {{provider_api_key}}')]),
        create_n('201 Low severity notification','low_notification_id',N|{'severity':'Low'}),
        req('200 Low severity not queued','GET','{{notifications_url}}/notifications/{{low_notification_id}}/deliveries',tests=['pm.test("no external delivery",()=>pm.expect(pm.response.json()).to.eql([]));']),
        mode('unavailable'),create_n('201 Queue during provider outage'),
        dispatch('200 Outage schedules retry',tests=['pm.test("retrying",()=>pm.expect(pm.response.json().retrying).to.be.above(0));']),
        deliveries('200 Retry includes backoff',tests=['pm.test("backoff",()=>{const d=pm.response.json()[0];pm.expect(d.status).to.eql("Retrying");pm.expect(d.next_attempt_at).to.be.a("string");});']),mode('normal')]
    recovery=[dispatch('200 Recovery after backoff'),deliveries('200 Recovered delivery',tests=['pm.test("recovered",()=>pm.expect(pm.response.json()[0].status).to.eql("Delivered"));'])]
    workflow=[create_p(),action('201 Assigned workflow step one',1,'action_1'),action('201 Assigned workflow step two',2,'action_2')]
    scan=[req('200 Scan stale actions','POST','{{playbooks_url}}/workflow-alerts/scan',tests=['pm.test("new alerts",()=>pm.expect(pm.response.json().alerted).to.be.at.least(2));']),
        req('200 Scan again without duplicates','POST','{{playbooks_url}}/workflow-alerts/scan',tests=['pm.test("deduplicated",()=>{const r=pm.response.json();pm.expect(r.alerted).to.eql(0);pm.expect(r.already_alerted).to.be.at.least(2);});']),
        req('200 Analyst sees own workflow alerts','GET','{{playbooks_url}}/workflow-alerts',token='analyst',tests=['pm.test("own only",()=>pm.response.json().forEach(r=>pm.expect(r.notified_user_id).to.eql(2)));']),
        req('403 Employee cannot see workflow alerts','GET','{{playbooks_url}}/workflow-alerts',403,token='employee'),
        req('200 Advance first workflow action','PUT','{{playbooks_url}}/actions/{{action_1}}/status',body={'status':'In Progress'})]
    faults=[req(f'500 Service {n} controlled internal failure','GET','{{'+key+'_url}}/diagnostics/fault',500) for n,key in [(7,'vulnerabilities'),(8,'notifications'),(9,'playbooks')]]
    locked=[req(f'503 Service {n} database locked','POST',url,503,body) for n,url,body in [(7,'{{vulnerabilities_url}}/vulnerabilities',V),(8,'{{notifications_url}}/notifications',N),(9,'{{playbooks_url}}/playbooks',P)]]
    folders=[folder('0 Authentication','Real Service 1 login. Passwords and tokens are never printed.',login),
             folder('1 Service 7 status codes','Status policy and pagination.',s7),folder('2 Service 8 status codes','Status policy, ownership, idempotency.',s8),
             folder('3 Service 9 status codes','Status policy and ordered workflow.',s9),folder('4 API versioning','v1/v2 compatibility and migration.',version),
             folder('5 Provider','Configured provider; ends in normal mode with one retry waiting for backoff.',provider),
             folder('5b Provider recovery','Wait at least 31 seconds after folder 5.',recovery),
             folder('5c Provider wrong key','Recreate ONLY notifications with a wrong key before this folder.',[create_n(),dispatch('200 Rejected key fails immediately'),deliveries('200 HTTP 401 recorded',tests=['pm.test("failed once",()=>{const d=pm.response.json()[0];pm.expect(d.status).to.eql("Failed");pm.expect(d.last_error).to.eql("HTTP 401");pm.expect(d.attempts).to.eql(1);});'])]),
             folder('5d Provider unconfigured','Recreate notifications with an empty key.',[req('503 Provider not configured','POST','{{notifications_url}}/notifications/deliveries/dispatch',503)]),
             folder('6 Workflow setup','Create actions; wait 61 seconds before scan.',workflow),folder('6b Workflow alerts','Use stale threshold 1 minute.',scan),
             folder('6c Workflow restall','Wait 61 seconds after progress; worker must deliver the alerts.',[
                 req('200 New alert after progress','POST','{{playbooks_url}}/workflow-alerts/scan',tests=['pm.test("restall alerts",()=>pm.expect(pm.response.json().alerted).to.be.at.least(1));']),
                 req('200 Delivered workflow notifications','GET','{{notifications_url}}/notifications/user/2?limit=500',token='analyst',tests=['pm.test("workflow arrived",()=>pm.expect(pm.response.json().some(r=>r.title.startsWith("Response step stalled"))).to.eql(true));'])]),
             folder('7 Internal server errors','ENABLE_FAULT_INJECTION=true on isolated demonstration only.',faults),folder('8 Database unavailable','Run with run_postman --lock-database after authenticating.',locked)]
    collection={'info':{'name':'Joseph Awaida - Sprint II - Services 7-9','schema':'https://schema.getpostman.com/json/collection/v2.1.0/collection.json'},'event':[script(LOG_EXCHANGE)],'item':folders}
    values={'identity_url':'http://127.0.0.1:18000/Hassan-Nasrallah','vulnerabilities_url':'http://127.0.0.1:18007/Joseph-Awaida',
            'notifications_url':'http://127.0.0.1:18008/Joseph-Awaida','playbooks_url':'http://127.0.0.1:18009/Joseph-Awaida','provider_url':'http://127.0.0.1:19100'}
    env={'name':'Joseph Sprint II Docker','values':[{'key':k,'value':v,'enabled':True} for k,v in values.items()]+
         [{'key':r+'_password','value':'','type':'secret','enabled':True} for r in ROLES]+[{'key':'provider_api_key','value':'','type':'secret','enabled':True}]}
    OUT.write_text(json.dumps(collection,indent=2));ENV.write_text(json.dumps(env,indent=2))
    print(f'Wrote {sum(len(f["item"]) for f in folders)} scenarios and passwordless environment.')

if __name__=='__main__':build()
