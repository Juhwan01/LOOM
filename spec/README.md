# Agent Plugin 명세 부속 자료

- schemas: 제안 규격의 기계 판독용 JSON Schema (Draft 2020-12).
- examples/company-pack: 구조 검증된 가상 Process Pack. 실제 환경 매핑, 서명 및 승인이 없어 활성화 불가.
- examples/credential-fixture: 구조 검증용 비밀 없는 placeholder. 실제 자격증명 아님.
- AUTHORING_GUIDE.md: 외부 Agent에 전달할 작성 지침.
- conformance.md: 구현 및 Pilot 인수 테스트 사례.

동반 PDF의 의미 규칙이 추가로 적용됩니다. 전체 Core, validator 및 암호화/import 구현은 포함하지 않습니다.


**보강된 규범:** `DSL_AND_MAINTENANCE.md` 및 최신 schemas/를 함께 적용한다. 새 전체 발행본에는 `release_sequence`를 포함한다. `conformance/check_dsl.py`는 오프라인 검사 예제다.


최신 직무 및 공식 Subagent 규범: `PERSONA_AND_SPECIALIST.md` (계약 3). 기존 계약 2 표기와 충돌 시 최신 규범 및 Schema를 적용한다. `conformance/check_specialists.py`로 추가 예제를 검증한다.
