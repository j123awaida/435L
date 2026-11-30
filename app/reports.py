"""Service 6: Security Reports (Mohammad Nasrallah).

Reports are derived from live system data collected from the owning services, never from
stored summaries, so every figure reflects the database at request time.
"""
from collections import Counter
from fastapi import APIRouter, Depends, Header
from .auth import allowed
from .common import create_app
from .errors import install_error_handlers
from .ratelimit import rate_limited
from .reporting import BREAKERS, SOURCES, Collection, tally
from .sprint456_models import (PREFIX, ActivityReport, AssetReport, CircuitStatus, IncidentReport, SummaryReport,
                               ThreatReport, VulnerabilityReport)

app = install_error_handlers(create_app('Service 6: Security Reports', PREFIX), PREFIX)
r = APIRouter(prefix=PREFIX + '/reports', tags=['Security Reports'])

# Service 6 authorization table: administrators and auditors only.
# Analysts have no report generation access; employees have no access at all.
reporting_roles = allowed('admin', 'auditor')

# Sprint II: report generation fans out to six services, so each user gets a bounded budget.
report_budget = rate_limited('report generation', 'REPORT_RATE_LIMIT', '10/60', reporting_roles)

OPEN_INCIDENT_STATES = ('Open', 'Under Investigation', 'Mitigated')
RECENT_THREATS = 5


def collection(authorization: str | None = Header(default=None, alias='Authorization'), user=Depends(report_budget)):
    """Forward the caller's own credentials to each source service."""
    return Collection(authorization)


@r.get('/summary', summary='Generate security summary report',
        description='Overall platform status: user, asset, open incident and critical threat totals.',
        response_model=SummaryReport)
def summary(data: Collection = Depends(collection)):
    incidents = data.get('incidents')
    threats = data.get('threats')
    return {'users': len(data.get('users')),
            'assets': len(data.get('assets')),
            'open_incidents': sum(1 for i in incidents if i.get('status') in OPEN_INCIDENT_STATES),
            'critical_threats': sum(1 for t in threats if t.get('severity') == 'Critical'),
            'sources': data.status()}


@r.get('/incidents', summary='Generate incident report',
        description='Incident statistics: total records and distribution by severity and lifecycle status.',
        response_model=IncidentReport)
def incidents(data: Collection = Depends(collection)):
    records = data.get('incidents')
    return {'total_incidents': len(records),
            'incidents_by_severity': tally(records, 'severity'),
            'incidents_by_status': tally(records, 'status'),
            'sources': data.status()}


@r.get('/assets', summary='Generate asset report',
        description='Asset statistics: total records, count of critical assets and distribution by asset type.',
        response_model=AssetReport)
def assets(data: Collection = Depends(collection)):
    records = data.get('assets')
    return {'total_assets': len(records),
            'critical_assets': sum(1 for a in records if a.get('criticality') == 'Critical'),
            'assets_by_type': tally(records, 'asset_type'),
            'sources': data.status()}


@r.get('/threats', summary='Generate threat report',
        description='Threat intelligence statistics: totals, distribution by severity and type, and the most '
                    'recently added indicators.',
        response_model=ThreatReport)
def threats(data: Collection = Depends(collection)):
    records = data.get('threats')
    recent = sorted(records, key=lambda t: (t.get('created_at') or '', t.get('id') or 0), reverse=True)
    return {'total_threats': len(records),
            'threats_by_severity': tally(records, 'severity'),
            'threats_by_type': tally(records, 'threat_type'),
            'recent_threats': recent[:RECENT_THREATS],
            'sources': data.status()}


@r.get('/vulnerabilities', summary='Generate vulnerability report',
        description='Vulnerability statistics: totals, distribution by severity and status, and the count of '
                    'critical vulnerabilities.',
        response_model=VulnerabilityReport)
def vulnerabilities(data: Collection = Depends(collection)):
    records = data.get('vulnerabilities')
    return {'total_vulnerabilities': len(records),
            'vulnerabilities_by_severity': tally(records, 'severity'),
            'vulnerabilities_by_status': tally(records, 'status'),
            'critical_vulnerabilities': sum(1 for v in records if v.get('severity') == 'Critical'),
            'sources': data.status()}


@r.get('/activity', summary='Generate activity report',
        description='Security activity statistics derived from audit records: total activities, total and failed '
                    'login attempts, and the most frequently performed actions.',
        response_model=ActivityReport)
def activity(data: Collection = Depends(collection)):
    # Sprint II optimization: Service 5 counts actions in SQL (GET /logs/statistics) instead of this
    # service downloading every audit record page by page to count them here.
    statistics = data.log_statistics()
    actions = Counter(statistics['actions'])
    ranked = sorted(actions.items(), key=lambda item: (-item[1], item[0]))
    return {'total_activities': statistics['total'],
            'login_attempts': actions['Login'] + actions['Login failed'],
            'failed_login_attempts': actions['Login failed'],
            'most_performed_actions': [{'action': name, 'count': count} for name, count in ranked],
            'sources': data.status()}



@r.get('/circuits', summary='Inspect source circuit breakers',
        description='Sprint II. Administrators and auditors see the circuit breaker protecting each source service: '
                    'state (closed, open, half_open), consecutive failures, thresholds, seconds until the next trial '
                    'call and recent state transitions. Not rate limited, so operators can always inspect it.',
        response_model=list[CircuitStatus])
def circuits(user=Depends(reporting_roles)):
    return [BREAKERS[name].snapshot() for name in sorted(SOURCES)]


app.include_router(r)
