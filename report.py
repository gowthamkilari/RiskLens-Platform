"""Read-only RiskLens reporting extension; Python standard library only."""
import argparse
import getpass
import html
import json
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.parse import urlparse
from datetime import datetime, timezone


def fetch(base, path, token=None, payload=None):
    headers = {'Accept': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    if payload is not None:
        headers['Content-Type'] = 'application/json'
    req = Request(base.rstrip('/') + '/api/v1/' + path, headers=headers,
                  data=None if payload is None else json.dumps(payload).encode())
    with urlopen(req, timeout=20) as response:
        return json.load(response)


def collect(base, username, password):
    token = fetch(base, 'auth/login', payload={'username': username, 'password': password})['access_token']
    risks = []
    while True:
        page = fetch(base, f'risk/risks?limit=200&offset={len(risks)}', token)
        risks.extend(page)
        if len(page) < 200:
            break
    return {'source': 'Live API snapshot (sequential reads)', 'risks': risks,
            'risk': fetch(base, 'risk/summary', token), 'ai': fetch(base, 'ai/summary', token)}


def demo():
    risks = [dict(id=1,title='Duplicate supplier payments',category='financial',owner='Finance',status='open',likelihood=4,impact=5,inherent_score=20,residual_score=20,residual_rating='critical',gaps=[dict(code='NO_CONTROL',severity='high'),dict(code='ABOVE_APPETITE',severity='high')]),
             dict(id=2,title='Incomplete model review',category='ai_model',owner='Model team',status='mitigating',likelihood=3,impact=4,inherent_score=12,residual_score=8.4,residual_rating='medium',gaps=[dict(code='TEST_OVERDUE',severity='medium')])]
    cells = [[0]*5 for _ in range(5)]
    for r in risks:
        cells[5-r['impact']][r['likelihood']-1] += 1
    return {'source':'Synthetic demonstration — not client evidence','risks':risks,'risk':{'open_risks':2,'risk_appetite':9,'heatmap_inherent':{'cells':cells},'gap_counts':{'high':2,'medium':1},'residual_rating_counts':{'critical':1,'medium':1}},'ai':{'by_tier':{'high':1},'by_status':{'registered':1}}}


def render(data):
    e = lambda x: html.escape(str(x), quote=True)
    summary = data['risk']; ai = data['ai']
    risks = sorted((r for r in data['risks'] if r['status'] != 'closed'), key=lambda r: (-r['residual_score'], r['id']))
    def table(headers, rows):
        return '<table><thead><tr>'+''.join('<th>'+e(x)+'</th>' for x in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+e(x)+'</td>' for x in row)+'</tr>' for row in rows)+'</tbody></table>'
    heat = '<table><tr><th>Impact / likelihood</th>'+''.join(f'<th>{i}</th>' for i in range(1,6))+'</tr>'
    for i,row in enumerate(summary['heatmap_inherent']['cells']):
        heat += f'<tr><th>{5-i}</th>'+''.join(f'<td class="h{min(4,((5-i)*(j+1)-1)//5)}">{e(n)}</td>' for j,n in enumerate(row))+'</tr>'
    heat += '</table>'
    recommendations = {'NO_CONTROL':'Assign a control owner and design a control.', 'ABOVE_APPETITE':'Escalate for treatment or documented acceptance.', 'TEST_OVERDUE':'Schedule and document control testing.', 'NEVER_TESTED':'Collect initial test evidence.', 'WEAK_CONTROLS':'Review control design and effectiveness.', 'CONTROL_NO_OWNER':'Assign a control owner.', 'RISK_NO_OWNER':'Assign a risk owner.'}
    actions = [(r['id'],g['severity'],g['code'],recommendations.get(g['code'],'Review with risk owner.')) for r in risks for g in r['gaps']]
    actions.sort(key=lambda a: {'high':0,'medium':1,'low':2}.get(a[1],3))
    financial = [r for r in risks if r['category']=='financial']
    return f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RiskLens | Risk review</title><style>body{{font:16px system-ui;color:#182b3b;background:#f3f6f8;margin:0}}main{{max-width:1100px;margin:auto;padding:32px}}section{{background:white;padding:24px;margin:20px 0;border:1px solid #dce4ea;border-radius:10px;overflow:auto}}h1,h2{{color:#173b55}}table{{border-collapse:collapse;width:100%;font-size:14px}}td,th{{padding:10px;border-bottom:1px solid #dce4ea;text-align:left}}th{{background:#edf2f5}}.h0{{background:#e1f2e6}}.h1{{background:#c9e8d1}}.h2{{background:#fff0ba}}.h3{{background:#ffd5aa}}.h4{{background:#f5b6b6}}.kpi{{display:flex;gap:24px;flex-wrap:wrap}}.kpi b{{font-size:28px;display:block}}@media print{{body{{background:white}}section{{break-inside:avoid}}main{{padding:0}}}}</style><main><h1>RiskLens | Risk &amp; compliance review</h1><p>{e(data['source'])} · {e(datetime.now(timezone.utc).isoformat(timespec='seconds'))}</p><section class="kpi"><div><b>{e(summary['open_risks'])}</b>Non-closed risks</div><div><b>{e(summary['gap_counts'].get('high',0))}</b>High-severity gaps</div><div><b>{len(financial)}</b>Financial risks</div><div><b>{e(summary['risk_appetite'])}</b>Risk appetite score</div></section><section><h2>Inherent risk heatmap</h2><p>Cells show risk counts; shading indicates likelihood × impact, not count.</p>{heat}</section><section><h2>Prioritized risk register</h2>{table(['ID','Risk','Category','Owner','Status','Inherent','Residual','Rating'],[(r['id'],r['title'],r['category'],r['owner'] or 'Unassigned',r['status'],r['inherent_score'],r['residual_score'],r['residual_rating']) for r in risks])}</section><section><h2>Control remediation workstream</h2>{table(['Risk ID','Severity','Gap','Suggested action'],actions)}<p>Suggestions are rule-based and require owner review; they are not GenAI outputs or compliance certifications.</p></section><section><h2>Financial risk review</h2>{table(['Risk','Residual score','Owner'],[(r['title'],r['residual_score'],r['owner'] or 'Unassigned') for r in financial])}<p>Scores are ordinal risk indicators, not monetary loss estimates.</p></section><section><h2>AI model governance</h2>{table(['Risk tier','Count'],ai['by_tier'].items())}{table(['Lifecycle status','Count'],ai['by_status'].items())}</section><p>Confidential when generated from live data. API summaries may be capped at 5,000 risks; sequential reads may differ during concurrent updates. Print to PDF using your browser.</p></main></html>'''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--demo',action='store_true'); p.add_argument('--base',default='http://localhost:8000'); p.add_argument('--username',default='admin'); p.add_argument('--output',type=Path,default=Path('risk-review.html'))
    a=p.parse_args()
    u=urlparse(a.base)
    if not a.demo and (u.scheme!='https' and not (u.scheme=='http' and u.hostname in ('localhost','127.0.0.1','::1'))):
        p.error('Use HTTPS for remote servers.')
    data=demo() if a.demo else collect(a.base,a.username,getpass.getpass('RiskLens password: '))
    with a.output.open('x',encoding='utf-8') as f: f.write(render(data))
    print(a.output.resolve())

if __name__=='__main__': main()
