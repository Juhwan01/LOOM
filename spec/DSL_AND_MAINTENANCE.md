# DSL 및 Pack Maintenance 계약

## 정규 형식
UTF-8 JSON, manifest.protocol = "3". 기존 계약 1의 미배포 예시는 release_sequence와 기존 의미를 보존하여 마이그레이션한다. 구형 Core는 미지원 계약을 거부한다. 문서 표지에 버전 태그를 추가하지 않는다. `release_sequence`는 조직·pack_id 별 단조 증가 정수이며 관리자 발행본에 서명한다. 같은 번호·같은 해시는 멱등, 다른 해시는 거부. 이전 내용 복구도 새 번호의 전체 발행본으로 승인한다. 서명 없는 후보는 미리보기만 허용.

## 선언형 DSL
기존 process.mode, trigger, notification_ref, response_ref, mapping_ref 및 capability 계약 유지. 추가 이벤트: jira_assignee_changed (담당자 변경), jira_field_changed (field_ref 필수), jira_status_transition (status_ref 필수). 모두 native_automation, mapping_ref, automation_ref 필수. 상태/필드 참조는 Jira mapping.entries의 키이며 실제 공급자 값은 관리자 검증. 이 규격을 수용한다고 자동화 생성 API가 구현된 것은 아니다.

조건은 선택적 `condition`과 `fact_bindings`의 쌍. fact는 선언된 ID, source=jira_field, field_ref는 mapping.entries 키, value_type은 string/number/boolean. 공급자 값은 검증된 adapter/native automation으로 동일 의미의 스칼라에 매핑; 임의 타입 강제 변환 금지. eq/ne/in 비교, all/any/not 재귀 조합. 누락/오류/타입 불일치 값은 unknown. all: false 우선, 다음 unknown; any: true 우선, 다음 unknown; not unknown=unknown. true인 경우만 해당 공식 action 실행, false는 건너뜀, unknown은 대기/초안 및 확인 요청. 깊이 8, leaf 128, 배열 32 한도. 텍스트 지침은 자동 승인·실행 조건이 아님. 임의 코드, 평가식, 동적 Tool 추가 금지. 기존 condition 없는 규칙은 trigger 충족 시 기존 동작 유지.

scope_filter는 process 전용 추가 제한. 기존 scope와 AND 결합. teams/projects/roles 배열 내부 OR, 서로 다른 차원 AND. 비어 있는 배열 금지. teams는 현재 업무의 확인된 소유 팀 ID, projects는 project module ID, roles는 현재 작업의 확인된 actor role ID(수신자와 별개). 불명확하면 해당 자동 action 금지. projects/roles는 required 의존성 선언. 권한 상승 금지. 범위와 override 전체 검증은 production validator에서 수행.

## 기본 Core 관리 기능
`pack-maintenance` 관리 Skill은 후보 생성/수정, 검사, 변경 전후 설명을 안내한다. `pack-import`는 승인된 전체 Pack만 이식. 이름은 구현 예시. 기존 Agent를 작성자로 활용; 별도 LLM, 서버, 상시 실행 엔진 없음. 관리자만 보호된 Git 저장소에서 브랜치/PR, 실제 업무 승인, 서명, 배포 가능. 로컬 역할명이나 Skill은 권한 근거가 아니다.

1. 승인된 현재 manifest digest 및 변경 요청/근거를 기준으로 후보 브랜치 생성. Credential/개인 환경 미접근.
2. 변경 대상과 역방향 전이 의존성, 모든 Scope 및 override, 응답과 템플릿 영향 확인. 관련 없는 모듈 보존. 삭제는 모든 의존 참조를 함께 변경하지 않으면 실패.
3. 후보 전체의 Schema, 해시, 경로, 참조, 순환, scope, override, response, 조건과 허용 capability 검증. 정상/실패/미확인 사례를 테스트하고 담당자 의미 검토. Agent 자동 수정은 후보만, 실패를 우회하지 않는다.
4. 사람에게 변경 전후, 영향 대상, 테스트 결과, 알림 미리보기, 미확정/외부 작업, 승인 여부 표시. 오래된 baseline이면 최신 승인본에 변경안 재적용하고 재검증. 보호된 PR 승인 및 별도 서명으로 전체 immutable snapshot 발행.
5. Jira Automation 변경은 관리자 권한으로 별도 dry-run/적용 및 실제 결과 확인. 규칙 ID만으로 동일 동작을 보장하지 않음: 대상/조건/수신자/승인/실행자 확인. 불일치하면 해당 자동 action 제한. 로컬 snapshot과 외부 서비스는 단일 트랜잭션이 아니므로 전환 중 중복/누락 방지 계획 및 복구 책임 지정.
6. 직원은 전체 승인 Pack 수신 후 검증 및 atomic 활성화. 기존 인증/프로필/개인 Skills 유지. 작업 중에는 공식 write/notify 직전 digest와 범위 확인. 다른 버전이면 재평가. 중앙 강제 동기화 없음; 온라인 시 기존 회사 배포 경로에서 최신 승인본 확인, 고위험 공식 작업에서 최신 확인 불가 시 차단. 롤백은 이전 내용의 새 승인 발행본; 이미 전송된 Slack 메시지는 자동 취소하지 않음.

## 검증 범위
`conformance/check_dsl.py`는 실제 오프라인 참조 검사 예제다. 실행: `python -m pip install jsonschema` (필요시), `python conformance/check_dsl.py`. 구조, 해시, 일부 참조/순환, 조건 truth table, 복합 scope 예시, 오류 입력을 검사한다. 생산용 서명/ZIP/범위 전체/승인/외부 자동화/실제 agent 이식 테스트를 대체하지 않는다. 실제 회사 자료의 Specification by Example과 복수 Agent 독립 생성/동작 비교가 남아 있다.


최신 직무 및 공식 Subagent 규범: `PERSONA_AND_SPECIALIST.md` (계약 3). 기존 계약 2 표기와 충돌 시 최신 규범 및 Schema를 적용한다. `conformance/check_specialists.py`로 추가 예제를 검증한다.
