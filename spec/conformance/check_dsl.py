"""Offline reference checks. Not an importer, security boundary or Jira runtime."""
import json, hashlib, pathlib, copy, re
from jsonschema import Draft202012Validator
BASE=pathlib.Path(__file__).resolve().parent.parent
S=json.loads((BASE/'schemas/module.schema.json').read_text())
M=json.loads((BASE/'schemas/manifest.schema.json').read_text())

def evaluate(c,facts):
    # Three-valued logic: None = unknown; only True authorizes a rule.
    if 'all' in c:
        v=[evaluate(i,facts) for i in c['all']]; return False if False in v else None if None in v else True
    if 'any' in c:
        v=[evaluate(i,facts) for i in c['any']]; return True if True in v else None if None in v else False
    if 'not' in c:
        v=evaluate(c['not'],facts); return None if v is None else not v
    if c['fact'] not in facts or facts[c['fact']] is None:return None
    a=facts[c['fact']]; same=lambda b: type(a)==type(b) or (type(a) in (int,float) and type(b) in (int,float))
    vals=c.get('values',[c.get('value')])
    if not all(same(b) for b in vals):return None
    eq=lambda b:a==b
    return any(eq(b) for b in vals) if c['op']=='in' else eq(c['value']) if c['op']=='eq' else not eq(c['value'])

def leaves(c,depth=0):
    if depth>8:raise ValueError('CONDITION_DEPTH')
    if 'all' in c or 'any' in c:
        for x in c.get('all',c.get('any',[])):yield from leaves(x,depth+1)
    elif 'not' in c:yield from leaves(c['not'],depth+1)
    else:yield c

def scope_matches(filters,context):
    return all(context.get(k) in values for k,values in filters.items())

def check_modules(modules):
    V=Draft202012Validator(S); by={}
    for m in modules:
        V.validate(m)
        if m['id'] in by:raise ValueError('DUPLICATE_ID')
        by[m['id']]=m
    teams={t['id'] for m in modules if m['kind']=='organization' for t in m['data']['teams']}
    def target(m,i,kind=None):
        if i not in m['required'] or i not in by or (kind and by[i]['kind']!=kind):raise ValueError('REF_INVALID '+i)
        return by[i]
    visiting=set(); done=set()
    def dfs(i):
        if i in visiting:raise ValueError('DEP_CYCLE')
        if i in done:return
        visiting.add(i); m=by[i]
        if set(m['required']) & set(m['optional']):raise ValueError('DUPLICATE_DEP')
        for j in m['required']:
            if j not in by:raise ValueError('REF_MISSING '+j)
        for j in m['required']+m['optional']:
            if j in by:dfs(j)
        visiting.remove(i); done.add(i)
    for i in by:dfs(i)
    for m in modules:
        d=m['data']; k=m['kind']; scope=m['scope']; st=scope['type']; sr=scope.get('ref')
        if st=='team' and sr not in teams:raise ValueError('SCOPE_REF')
        if st in ('project','role') and (sr not in by or by[sr]['kind']!=st):raise ValueError('SCOPE_REF')
        if 'override_of' in m:
            parent=target(m,m['override_of'],k); old=parent['data']; changed={ '/data/'+f for f in set(old)|set(d) if old.get(f)!=d.get(f)}
            if not changed <= set(parent.get('overridable_fields',[])):raise ValueError('OVERRIDE_FORBIDDEN')
            if k=='policy':raise ValueError('POLICY_OVERRIDE_REVIEW')
        if k=='organization':
            for i in d['role_refs']:target(m,i,'role')
        if k=='specialist-agent':
            target(m,d['role_ref'],'role')
            for i in d['skill_refs']:target(m,i,'skill')
            for f in ('input_contract_ref','output_contract_ref'):target(m,d[f],'response')
            if not any(by[i]['kind']=='policy' and by[i]['data']['mandatory'] for i in m['required']):raise ValueError('SPECIALIST_POLICY')
            if set(d['required_capabilities']) & set(d['optional_capabilities']):raise ValueError('SPECIALIST_CAP_DUP')
            for cap in d['required_capabilities']:
                if not any(by[i]['kind']=='connection' and cap in by[i]['data']['capabilities'] for i in m['required']):raise ValueError('SPECIALIST_CAP_REF')
            for cap in d['optional_capabilities']:
                if not any(i in by and by[i]['kind']=='connection' and cap in by[i]['data']['capabilities'] for i in m['required']+m['optional']):raise ValueError('SPECIALIST_OPTIONAL_CAP_REF')
            if any(by[i]['kind']=='specialist-agent' for i in m['required']+m['optional'] if i in by):raise ValueError('SPECIALIST_NESTING')
        if k=='response':
            t=target(m,d['template_ref'],'template'); fs=[x['name'] for x in d['fields']]; tokens=set(re.findall(r'\{\{([a-z0-9._-]+)\}\}',t['data']['text']))
            if len(fs)!=len(set(fs)) or not tokens<=set(fs) or not {x['name'] for x in d['fields'] if x['required']}<=tokens:raise ValueError('RESPONSE_TEMPLATE')
        if k=='notification':
            target(m,d['response_ref'],'response'); target(m,d['channel_ref'],'mapping')
            for i in d['recipient_roles']:target(m,i,'role')
        if k=='process':
            for f,k2 in [('skill_ref','skill'),('response_ref','response'),('notification_ref','notification'),('mapping_ref','mapping'),('specialist_ref','specialist-agent')]:
                if f in d:target(m,d[f],k2)
            if set(d['required_capabilities']) & set(d['optional_capabilities']):raise ValueError('CAPABILITY_DUPLICATE')
            if not set(d['fallback'])<=set(d['required_capabilities']+d['optional_capabilities']):raise ValueError('FALLBACK_REF')
            for t in d.get('scope_filter',{}).get('teams',[]):
                if t not in teams:raise ValueError('FILTER_TEAM')
            for f,k2 in [('projects','project'),('roles','role')]:
                for i in d.get('scope_filter',{}).get(f,[]):target(m,i,k2)
            mp=by[d['mapping_ref']]['data'] if 'mapping_ref' in d else None
            if d['trigger']['type'].startswith('jira_') or 'condition' in d:
                if not mp or mp['provider']!='jira':raise ValueError('MAPPING_PROVIDER')
                for f in ('status_ref','field_ref'):
                    if f in d['trigger'] and d['trigger'][f] not in mp['entries']:raise ValueError('TRIGGER_REF')
            if 'condition' in d:
                bs=d['fact_bindings']; ls=list(leaves(d['condition']))
                if len(ls)>128:raise ValueError('CONDITION_SIZE')
                for f in bs.values():
                    if f['field_ref'] not in mp['entries']:raise ValueError('FACT_MAPPING')
                for l in ls:
                    if l['fact'] not in bs:raise ValueError('FACT_REF')
                    typ=bs[l['fact']]['value_type']; types={'string':(str,),'boolean':(bool,),'number':(int,float)}[typ]
                    for val in l.get('values',[l.get('value')]):
                        if type(val) not in types:raise ValueError('FACT_TYPE')
    return by

def load_fixture():
    p=BASE/'examples/company-pack'; m=json.loads((p/'manifest.json').read_text()); Draft202012Validator(M).validate(m); mods=[]
    for e in m['modules']:
        raw=(p/e['path']).read_bytes(); assert hashlib.sha256(raw).hexdigest()==e['sha256']; x=json.loads(raw); assert x['id']==e['id']; mods.append(x)
    return m,mods

def test():
    manifest,mods=load_fixture(); check_modules(mods); print('PASS fixture schema, hashes, selected references and graph')
    p=next(m for m in mods if m['id']=='process.handoff'); c=p['data']['condition']
    for a in (True,False):
        for b in (True,False):
            for u in (True,False):assert evaluate(c,{'requirement-approved':a,'design-approved':b,'urgent':u})==(a and (b or u))
    assert evaluate(c,{'requirement-approved':True,'urgent':False}) is None
    assert evaluate({'not':{'fact':'x','op':'eq','value':True}}, {}) is None
    assert evaluate({'fact':'x','op':'ne','value':True}, {'x':'true'}) is None
    assert scope_matches(p['data']['scope_filter'],{'teams':'product','projects':'project.example'})
    assert not scope_matches(p['data']['scope_filter'],{'teams':'engineering','projects':'project.example'})
    print('PASS 8 truth-table cases, unknown/NOT, compound scope')
    def bad(label,fn):
        ms=copy.deepcopy(mods); pr=next(m for m in ms if m['id']=='process.handoff'); fn(ms,pr)
        try:check_modules(ms)
        except Exception:print('PASS rejected '+label); return
        raise AssertionError('Accepted '+label)
    bad('missing module',lambda ms,p:ms.remove(next(x for x in ms if x['id']=='skill.handoff')))
    bad('cycle',lambda ms,p:p['required'].append(p['id']))
    bad('duplicate id',lambda ms,p:ms.append(copy.deepcopy(p)))
    bad('missing automation',lambda ms,p:p['data'].pop('automation_ref'))
    bad('unknown fact',lambda ms,p:p['data']['condition']['all'][0].update(fact='unknown'))
    bad('wrong fact type',lambda ms,p:p['data']['condition']['all'][0].update(value='true'))
    bad('unknown mapping',lambda ms,p:p['data']['fact_bindings']['urgent'].update(field_ref='absent'))
    bad('wrong team',lambda ms,p:p['data']['scope_filter'].update(teams=['unknown']))
    bad('unknown action',lambda ms,p:p['data'].update(action='exec'))
    bad('empty condition',lambda ms,p:p['data'].update(condition={'all':[]}))
    for trig in [{'type':'jira_assignee_changed'},{'type':'jira_field_changed','field_ref':'urgent-field'}]:
        ms=copy.deepcopy(mods); next(m for m in ms if m['id']=='process.handoff')['data']['trigger']=trig; check_modules(ms)
    print('PASS assignee and field change shapes')
    assert any(x['blocking'] for x in manifest['unresolved']); print('Fixture remains unsigned/unresolved: not eligible for activation.')
if __name__=='__main__':test()
