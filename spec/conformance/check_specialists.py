"""Offline contract checks only; no Host execution or security enforcement."""
import copy
from check_dsl import load_fixture,check_modules, S, M
from jsonschema import Draft202012Validator

Draft202012Validator.check_schema(S);Draft202012Validator.check_schema(M)
manifest,mods=load_fixture();check_modules(mods)
print(f'PASS {len(mods)} modules including QA role and specialist; manifest/hash/schema/reference checks')
def bad(label,change):
    ms=copy.deepcopy(mods); a=next(m for m in ms if m['kind']=='specialist-agent');change(ms,a)
    try:check_modules(ms)
    except Exception: print('PASS rejected '+label);return
    raise AssertionError(label)
bad('missing role',lambda ms,a:ms.remove(next(m for m in ms if m['id']=='role.qa')))
bad('wrong role kind',lambda ms,a:a['data'].update(role_ref='skill.qa-review'))
bad('missing input contract',lambda ms,a:a['data'].pop('input_contract_ref'))
bad('write capability',lambda ms,a:a['data']['required_capabilities'].append('github.write'))
bad('unapproved tool field',lambda ms,a:a['data'].update(tools=['Bash']))
bad('missing connection dependency',lambda ms,a:a['required'].remove('connection.github'))
bad('recursive dependency',lambda ms,a:a['required'].append(a['id']))
bad('removed skill',lambda ms,a:ms.remove(next(m for m in ms if m['id']=='skill.qa-review')))
bad('wrong scope',lambda ms,a:a.update(scope={'type':'team','ref':'nonexistent'}))
bad('native automation delegation',lambda ms,a:next(m for m in ms if m['kind']=='process')['data'].update(specialist_ref=a['id']))
print('PASS fixture remains blocked from activation; Host enforcement, result contracts and authorization need integration tests')
assert any(x['blocking'] for x in manifest['unresolved'])
