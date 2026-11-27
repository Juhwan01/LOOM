# Persona 및 회사 공식 Subagent 등록 규격

## 규격과 범위
- manifest.protocol = "3" (기계 호환성 식별자). 이전 계약 2는 미배포 설계로 간주하며 관리자가 manifest, 모듈 해시 및 승인본을 재생성하여 이관한다. 계약 2를 조용히 활성화하지 않는다. 기존 role/skill 의미 및 필드는 유지된다. 계약 3에서 specialist-agent는 선택 모듈이다. 본 절과 최신 Schema가 이전 본문의 계약 번호/종류 목록과 충돌하면 본 절을 우선한다.
- role은 사람의 전문 관점, skill은 수행 업무, response는 입력/출력 데이터 계약 및 표현, specialist-agent는 필요 시 Host native Subagent에 위임할 회사 공식 선언이다. 사람의 실제 소속, Audience, 실제 권한은 별개다. 기본 5개 역할은 예시이며 role ID는 열려 있다. 역할 추가에 Subagent 추가는 필수가 아니다.

## 등록 양식
공통 필수: id, kind, scope, owner, required, optional, data. role.data 필수: name, description, mission, responsibilities, perspectives, decision_criteria, risks, collaboration, boundaries, audience_focus. 조직 role_refs 및 required에 추가하고 직무별 업무/인계/수신 대상은 필요한 경우만 수정한다. 새 직무는 온보딩 선택 목록에 등장하되 기존 사용자의 primary/secondary role을 자동 변경하지 않는다.

specialist-agent.data 필수: title, purpose, role_ref, skill_refs(1개 이상), invocation(explicit_request 또는 on_demand_review), input_contract_ref 및 output_contract_ref(response 모듈), required_capabilities, optional_capabilities, execution_policy(read_only), fallback(parent_review_labeled 또는 block), completion_criteria, test_cases. required에는 role/skill/response/필수 연결 및 mandatory 정책 참조를 명시. 선택 capability의 연결은 required 또는 optional에 명시. optional 연결이 실제로 미연결이면 해당 근거 없이 제한적으로 진행하며 명시한다. 동일 capability의 필수/선택 중복 금지.

## 호출 및 실행 의미
기본 Agent가 현재 역할과 업무로 충분하면 호출하지 않는다. explicit_request는 사용자가 명시적으로 요청할 때만, on_demand_review는 사용자 요청 또는 독립 검토가 필요한 현재 업무에서만 가능. 자동 백그라운드 호출 금지. process.data.specialist_ref는 선택 필드로 agent_guided/agent_action 및 user_request/conflict_detected에 한한다. native_automation에서는 허용하지 않는다. 참조는 required에 기록한다. 프로세스/Agent/모든 참조 모듈의 적용 Scope 교집합, 실제 작업 및 소스 접근 권한, 승인 정책을 확인한다. 권한은 교집합만 허용하며 Scope는 권한 부여가 아니다.

Host 지원 확인 후 승인된 선언을 고정 dispatcher 또는 지원되는 공식 패키징으로 native Subagent에 전달한다. 회사 namespace를 사용하며 개인 파일/설정/Agent를 덮어쓰지 않는다. 임의 실행 코드, shell, hooks, 신규 MCP, 재귀 위임, 자율 쓰기, 백그라운드, 임의 모델/permissionMode 변경 금지. Host의 도구 제한이 실제로 적용되고 read-only operation 단위로 강제되는지 확인한다. Bash/편집/범용 쓰기 도구 및 Agent 호출 도구는 제공하지 않는다. 미지원·권한 부족·필수 입력/도구 누락이면 native 호출 금지. fallback은 부모 Agent의 명시된 제한 검토(독립 검토 아님) 또는 차단. 필수 근거 없으면 부모도 완료 주장 금지. 출력 계약 및 원본 근거 확인 후 반환; 공식 승인과 실제 기록은 기존 사람/부모 흐름에서 별도 처리. Host 제한은 로컬 악성 사용자에 대한 보안 경계가 아니다.

## 변경·삭제·검증
Pack Maintenance: 요청 → 기존 승인본과 비교 → role/skill/agent 및 org·프로젝트·알림 참조 영향 분석 → 후보 전체 Pack 작성 → Schema, typed references, required/optional, 순환, Scope, 계약 및 회귀 검사 → diff/기대 결과/미확정 사항 검토 → 관리자 승인·서명·발행 → 직원 전체 Pack 교체. role 삭제 시 기존 사용자 명시적 매핑 또는 재선택, 기존 개인 환경 보존. 참조된 agent 삭제는 의존성 수정 없이는 차단. 오래된 업무 세션은 공식 결과 전 최신 활성 규칙 확인. 실서비스 테스트는 Host 권한 강제, 도구 호출 제한, 입출력 계약, 선택 연결 누락, 실패 대안, 여러 Agent 생성 이식성을 포함한다.

예제: examples/company-pack/modules/role.qa.json, skill.qa-review.json, specialist.qa-review.json, response.qa-review.json. 실제 회사 데이터가 아닌 unsigned fixture다. check_specialists.py는 오프라인 참조 검사일 뿐 완성된 실행기 또는 보안 검증이 아니다.

ADR-140 Company Specialist Agent Contract: role/skill/response와 구분된 선택적 회사 공식 Subagent 선언 및 Host native 위임. ADR-141 Role Catalog Lifecycle: 기본 직무는 확장 가능, 조직 목록/사용자 프로필/참조를 분리하여 추가·수정·삭제. ADR-142 Restricted Delegation: 읽기 전용 전문 검토, 실제 제한 강제 확인, 불가하면 명시적 대체 또는 차단.
