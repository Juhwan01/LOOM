# Process Pack 작성 지침

Process Pack Protocol PDF와 schemas/를 규범으로 사용한다. 회사 자료와 기존 Pack(수정 시)을 입력한다. 별도 생성 서버를 요구하지 않는다.

## 출력
- 실제 파일 `manifest.json`, `modules/<id>.json`을 생성한다. 모든 등록 모듈의 원본 바이트 SHA-256을 manifest에 기록한다.
- `protocol`은 `3`이며 JSON Schema를 적용한다. 모든 모듈 참조, required/optional, scope, override, response를 의미 검증한다.
- 실제 회사 Jira 상태/필드/채널/역할 ID를 추정하지 않는다. 불명확한 정보는 unresolved에 blocking=true로 기록한다.
- 회사 공통, 팀, 프로젝트, 직무 범위를 구분하며 개인 환경을 변경하지 않는다.
- 비밀값, 실행 코드, Hook, MCP 설정, 원격 Schema 참조를 생성하지 않는다. 관리자만 승인 및 서명한다.
- 기존 Pack 변경은 관련 모듈만 수정하고 전체 참조와 해시를 재검증한다.

## 사용자에게 함께 보여줄 답변
1. 후보 Pack / 승인 대기
2. 해석한 규칙 및 적용 범위
3. 추가·수정·삭제 모듈과 영향
4. 실제 공식 문서·Slack 메시지 미리보기
5. 구조 검증 결과 및 확인이 필요한 업무 사실/서비스 매핑
6. 반환 파일 경로, 활성화 상태(미적용)

## 예시
examples/company-pack는 가상 회사이며 unsigned이고 unresolved에 blocking 항목이 있다. 실제 활성화하지 않는다. 실제 자료로 교체하고 관리자 승인 및 서명 후 검증한다.


**보강된 규범:** `DSL_AND_MAINTENANCE.md` 및 최신 schemas/를 함께 적용한다. 새 전체 발행본에는 `release_sequence`를 포함한다. `conformance/check_dsl.py`는 오프라인 검사 예제다.


최신 직무 및 공식 Subagent 규범: `PERSONA_AND_SPECIALIST.md` (계약 3). 기존 계약 2 표기와 충돌 시 최신 규범 및 Schema를 적용한다. `conformance/check_specialists.py`로 추가 예제를 검증한다.
