# Conformance checklist

| Test | Expected |
|---|---|
| Included fixture | JSON Schema, dependency references, acyclic graph, hash pass; activation blocked by unresolved + unsigned |
| Duplicate id / absent required ref | Reject |
| Missing optional ref | Accept only if no mandatory field references it |
| Required/optional cycle among present modules | Reject |
| Unknown kind/field/capability | Reject |
| Path traversal, symlink, extra file, changed digest | Reject |
| Same-scope conflicting override | Reject |
| Override mandatory policy or undeclared field | Reject |
| Allowed team template override | Resolve only for correct team |
| Unconnected optional Figma | Keep Pack; limit functionality |
| Team transfer | Recompute scope; keep personal skills and existing valid auth |
| Missing required response value | Draft/block; no official send |
| Jira Automation not verified | Do not report active |
| Bad credential signature/recipient/hash | Reject entire credential import |
| Valid credential with existing eligible auth | Preserve existing; no silent overwrite |
| Later credential import | Enable only after verification; no Process Pack reinstall |

These are acceptance cases, not implemented production tests. Included examples were validated for JSON Schema and process fixture reference/cycle/hash checks only.


**보강된 규범:** `DSL_AND_MAINTENANCE.md` 및 최신 schemas/를 함께 적용한다. 새 전체 발행본에는 `release_sequence`를 포함한다. `conformance/check_dsl.py`는 오프라인 검사 예제다.


최신 직무 및 공식 Subagent 규범: `PERSONA_AND_SPECIALIST.md` (계약 3). 기존 계약 2 표기와 충돌 시 최신 규범 및 Schema를 적용한다. `conformance/check_specialists.py`로 추가 예제를 검증한다.
