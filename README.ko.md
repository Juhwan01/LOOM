<div align="center">

<img src="docs/assets/loom-banner.svg" alt="LOOM — Weave your agents into your organization" width="100%">

<br>

[English](README.md) · **한국어**

<br>

**각자 쓰던 Agent는 그대로 두고, 회사의 공식 업무 접점만 하나의 규격으로 엮는 Claude Code 플러그인**

<br>

![status](https://img.shields.io/badge/status-design%20%26%20spec-e9b949?style=flat-square)
![host](https://img.shields.io/badge/host-Claude%20Code-245063?style=flat-square)
![protocol](https://img.shields.io/badge/Process%20Pack%20protocol-3-2aa198?style=flat-square)
![adrs](https://img.shields.io/badge/ADRs-001%E2%80%93142-5f7f8c?style=flat-square)
![license](https://img.shields.io/badge/license-Apache--2.0-3b6ea5?style=flat-square)

[개요](#loom이-뭔가요) · [아키텍처](#아키텍처) · [핵심 개념](#핵심-개념) · [스펙 돌려보기](#스펙-직접-돌려보기) · [로드맵](#로드맵) · [문서](#문서)

</div>

> [!IMPORTANT]
> **지금은 설계·명세 단계입니다.** 설치해서 쓸 수 있는 플러그인은 아직 없습니다.
> 이 레포에는 Pack 명세의 부속 자료인 JSON Schema, 가상 예제 Pack, 작성 지침과 오프라인 검증 스크립트가 들어 있습니다. 구현 진행 상황은 [로드맵](#로드맵)에서 확인하세요.

## LOOM이 뭔가요?

LOOM은 사내 구성원이 **자신이 쓰던 Agent와 LLM 그대로** 회사 업무를 수행하도록 돕는 로컬 플러그인입니다. 목표는 세 가지입니다.

1. Agent가 사용자 **직무의 판단 기준**을 이해한다.
2. Agent가 회사의 **공통 업무 규격**을 지킨다.
3. 서로 다른 직무가 **같은 사실**을 공유한다.

이를 위해 변하지 않는 부분과 회사마다 다른 부분, 그리고 비밀값을 서로 다른 조각으로 나눕니다.

| 조각 | 무엇인가 | 누가 관리하나 |
|---|---|---|
| **Core** | 고정 플러그인. 승인된 Pack을 로드·검증·선택하고 Context를 구성한다. 회사 업무 규칙을 하드코딩하지 않는다. | 플러그인 배포 |
| **Process Pack** | 회사 정책·역할·프로세스·템플릿·연결 요구사항을 담은 선언형 JSON 묶음. 비밀값이 없다. | 관리자 승인·서명 (작성은 어떤 Agent로든 가능) |
| **Credential Pack** | 사용자별로 사전 발급된 자격증명을 암호화해 전달하는 **선택적** 파일 | 관리자 발급, 사용자별 수신 |

비유하자면 Core는 집의 뼈대, Process Pack은 가구와 사용 규칙, Credential Pack은 안전하게 전달하는 출입 키입니다.

### 하는 것과 하지 않는 것

| LOOM이 하는 것 | LOOM이 하지 않는 것 |
|---|---|
| 사용자의 Agent를 최상위 Orchestrator로 둔다 | 중앙 Orchestrator, 상시 실행 서버, 자체 LLM serving |
| 회사 공식 접점(문서·업무 기록·Handoff·승인·알림)의 규격을 맞춘다 | 개인 Skill·Workspace·`CLAUDE.md`·작업 순서를 바꾸거나 강제 |
| 원본 서비스의 검색과 Grep·Git·LSP를 그대로 쓴다 | 전용 RAG, Vector DB, Graph DB, 임베딩 파이프라인 |
| 회사 규칙을 선언형 데이터(Pack)로 교체한다 | 임의 코드를 실행하는 DSL, 범용 Workflow Engine |
| Host의 세션·압축·Subagent 기능을 재사용한다 | 자체 Agent Harness, 장기 기억 엔진 |

## 아키텍처

<p align="center">
  <img src="docs/assets/architecture-overview.png" alt="LOOM 시스템 아키텍처: 관리자 제공 Pack → Adaptive Onboarding → Fixed Plugin Core → Personal Agent → 병렬 도구 사용 → 회사 공식 업무 접점" width="820">
</p>

회사 업무 정의(Process Pack)와 사용자 자격증명(Credential Pack)은 따로 전달되고, 도구는 Agent가 직접 호출합니다. 회사의 기존 Git 저장소와 Jira Automation을 재사용하며, 자체 상시 실행 서버는 범위에 없습니다.

| 경계 | 책임 |
|---|---|
| **Process Pack** | 회사 정책·역할·프로세스·템플릿·가이드·연결 요구사항 |
| **Credential Pack** | 사용자별 발급 가능 자격증명. 암호화해서 이식한 뒤 별도 저장 |
| **Core** | 승인된 Pack을 로드·검증·선택 |
| **Host / MCP** | 개인 추론, native 도구, 공식 MCP 직접 호출. 원본 서비스 권한이 그대로 적용됨 |

### 독립적인 수명주기

Core, Process Pack, Credential Pack, 사용자 Profile은 각자 따로 바뀝니다. 하나가 바뀌어도 나머지를 다시 설치하지 않습니다.

| 이런 일이 생기면 | 바뀌는 것 | 그대로인 것 |
|---|---|---|
| 회사 프로세스 변경 | 새 승인 Pack을 검증하고 통째로 교체 | 유효한 인증, 개인 Skill, 프로필 (삭제된 팀·직무를 참조하던 항목만 다시 선택) |
| 팀 이동 | 프로필 갱신, Scope 재계산, 인증 권한 재검증 | 플러그인과 Pack (재설치 불필요), 개인 Skill. Persona도 유지할 수 있음 |
| Token 만료·폐기 | 해당 연결만 제한하고 재인증 | Pack, 다른 연결 |
| Token을 나중에 발급 | Credential 추가 이식 → 실제 접근 확인 → 기능 활성화 | Process Pack (재설치 불필요) |
| 개인 Skill 변경 | 개인 Workspace에서 자유롭게 | 회사 Pack |

<details>
<summary><b>Unified Lightweight MCP</b> — 도구 연결 구조</summary>

<br>

<p align="center">
  <img src="docs/assets/unified-mcp.png" alt="Unified Lightweight MCP: Agent Host / MCP Client → Common Core → Service Adapters → Source Services" width="820">
</p>

GitHub·Jira·Slack·문서는 하나의 경량 로컬 MCP(Modular Monolith + Adapter)로 묶고, Figma는 Host가 공식 Remote MCP에 직접 연결합니다. 별도 LLM 추론이나 의미 검색 파이프라인은 넣지 않습니다.

| Adapter | Read | Write / Notify |
|---|---|---|
| GitHub | `search_code` `get_file` `get_pr` `get_diff` | `create_pr` `add_pr_comment` |
| Jira | `search_issues` `get_issue` `get_linked_issues` `discover_projects` | `create_issue` `update_issue` `transition_issue` `add_comment` |
| Slack | `search_messages` `get_thread` `find_channel` | `send_message` `reply_thread` |
| Docs / API | `get_structure` `get_section` `find_endpoint` `get_schema` | `validate_document` `publish_document` |

Tool 이름은 설계 예시입니다. 로컬 저장소가 있으면 Host의 Grep·Git·Read를 먼저 씁니다.

</details>

<details>
<summary><b>설계상 배포 구조</b> — 플러그인과 사용자 데이터</summary>

<br>

```text
company-plugin/                  # 고정 Core 배포물
├── .claude-plugin/plugin.json
├── .mcp.json
├── skills/{setup,help,connections,company-process,pack-maintenance,pack-import}/SKILL.md
├── hooks/hooks.json
├── core/{pack,scope,context,profile,capability,response}/
├── mcp-server/{core,auth,adapters,dist}/
└── schemas/  tests/

user-data/                       # 설치 캐시 바깥
├── process-packs/<pack-id>/<digest>/
├── active-pack.json
├── profile.json  setup-state.json
└── credential-index.json        # 비밀값 없는 참조

OS secure credential store       # 실제 인증 정보
```

디렉터리와 Skill 이름은 설계 단계의 예시이며 구현하면서 바뀔 수 있습니다.

</details>

## 핵심 개념

아래 내용은 명세가 정의한 동작입니다. 이를 수행하는 구현은 아직 없습니다.

### Process Pack — 회사 규칙을 데이터로

Process Pack은 `manifest.json` 하나와 `modules/<id>.json` 여러 개로 이루어진 UTF-8 JSON 묶음입니다. 모든 모듈은 안정적인 ID, 적용 Scope, 소유자, 의존성을 선언합니다.

```jsonc
{
  "id": "skill.handoff",
  "kind": "skill",
  "scope": { "type": "company" },
  "owner": "example-process-owner",
  "required": ["policy.common"],
  "optional": [],
  "data": { /* kind별로 엄격한 필드 계약 */ }
}
```

모듈 종류(`kind`)는 13가지입니다.

| 묶음 | kind | 담는 것 |
|---|---|---|
| 조직 | `organization` `role` `project` `guide` | 팀 카탈로그, 직무 관점, 프로젝트 리소스 연결, 온보딩 가이드 |
| 규칙 | `policy` `process` `notification` | 정책 규칙(필수 여부 선언), 공식 업무 접점과 실행 모드, 알림 정책 |
| 결과물 | `skill` `response` `template` | 선언적 지침, 공식 결과의 필드 계약, 표현 형식 |
| 연결 | `connection` `mapping` | 서비스 연결 요구사항, Jira 상태·필드와 Slack 채널 매핑 |
| 위임 | `specialist-agent` | 회사 공식 읽기 전용 Subagent 선언 (선택) |

지켜야 할 규칙은 단순합니다.

- **무결성** — `manifest.json`이 모든 모듈의 SHA-256을 기록하고, 운영 배포본은 Ed25519 서명(`manifest.sig`)을 붙입니다.
- **실행 금지** — Pack에는 실행 코드, Hook, MCP 설정, 비밀값을 넣을 수 없습니다.
- **추정 금지** — 확인되지 않은 Jira 상태·채널·ID는 지어내지 않고 `unresolved[]`에 기록합니다. `blocking: true`가 하나라도 있으면 후보 상태로 남아 활성화되지 않습니다.
- **명시적 의존성** — 참조는 `required` / `optional`에 선언하고, 누락·중복·순환·Scope 불일치는 거부합니다.

Pack은 전용 Builder 서비스 없이, 명세와 회사 자료를 받은 어떤 Agent로든 작성할 수 있습니다.

<p align="center">
  <img src="docs/assets/pack-authoring-flow.png" alt="Pack 작성 및 배포: 회사 업무 자료 + 독립 Protocol → 임의의 작성 Agent → 관리자 검토·검증 → 승인된 Pack 배포" width="820">
</p>

<details>
<summary><b>조건 DSL</b> — 확실할 때만 실행한다</summary>

<br>

`process` 모듈은 `condition`과 `fact_bindings`로 복합 조건을 표현합니다. 아래는 [예제 Pack](spec/examples/company-pack/modules/process.handoff.json)의 발췌입니다.

```json
"condition": {
  "all": [
    { "fact": "requirement-approved", "op": "eq", "value": true },
    { "any": [
      { "fact": "design-approved", "op": "eq", "value": true },
      { "fact": "urgent",          "op": "eq", "value": true }
    ] }
  ]
}
```

평가는 3값 논리입니다. 값이 없거나 타입이 맞지 않으면 `unknown`이 됩니다.

| 결과 | 동작 |
|---|---|
| `true` | 해당 공식 action을 실행할 수 있음 (승인·접근 권한·수신자·중복 검증은 별도) |
| `false` | 건너뜀 |
| `unknown` | 대기 또는 초안으로 돌리고 확인 요청 |

비교는 `eq` / `ne` / `in`, 조합은 `all` / `any` / `not`만 지원합니다. 임의 코드, 평가식, 동적 Tool 추가는 허용하지 않습니다. 자세한 규칙은 [`spec/DSL_AND_MAINTENANCE.md`](spec/DSL_AND_MAINTENANCE.md)에 있습니다.

</details>

### Scope — 누구에게 어떤 규칙이 적용되나

| 범위 | 적용 |
|---|---|
| **Company** | 회사 공식 공통 규칙 |
| **Team** | 현재 업무의 소유 팀 또는 명시적으로 지정된 팀 |
| **Project** | 현재 업무의 승인된 프로젝트 매핑 |
| **Role** | 직무 관점과 공식 전달 규격 |
| **User** | 개인 프로필과 개인 Skill. 공식 규칙을 덮어쓰지 않음 |

Team·Project·Role 모듈은 `override_of`로 상위 모듈을 지정해, 그 모듈이 `overridable_fields`로 열어 둔 필드만 재정의할 수 있습니다. 필수 정책은 재정의할 수 없고, User 범위는 공식 규칙을 덮어쓰지 않습니다. 팀을 옮기면 프로필만 고치고 다음 업무에서 Scope를 다시 계산합니다.

> [!NOTE]
> Scope와 Persona는 **적용할 규칙을 고르는 조건**이지 보안 ACL이 아닙니다. 실제 접근 권한은 항상 원본 서비스가 결정합니다.

### Persona — 말투가 아니라 관점

Persona는 담당자가 업무를 바라보는 관점과 판단 책임을 정의합니다. 기본 다섯 직무는 예시이고, 회사는 Process Pack에 `role` 모듈을 추가해 직무를 늘릴 수 있습니다(예제 Pack에는 QA가 들어 있습니다).

| Persona | Mission | 주요 관점 |
|---|---|---|
| **Designer** | 일관된 제품 경험 | 사용자 여정, 접근성, 디자인 시스템, 오류·로딩·빈 상태 |
| **Product Planner** | 목표를 실행 가능한 요구로 전환 | 사용자 문제, 정책, 예외, 우선순위, Acceptance Criteria |
| **Backend Engineer** | 안정적인 서비스 구현 | API Contract, 데이터 정합성, 동시성, 보안, 하위 호환성 |
| **Frontend Engineer** | 요구와 디자인을 UI로 구현 | 컴포넌트, 상태 관리, 타입, 접근성, API 연동 |
| **AI Engineer** | 유용하고 검증 가능한 AI 시스템 | 모델 적합성, Context, 평가, 비용·지연, Fallback |

주 직무의 핵심 관점은 세션 시작 시, 보조 직무와 상세 지침은 필요할 때만 불러옵니다. 업무가 다른 직무에 영향을 주면 해당 관점의 검토를 추가하고, 결과를 전달할 때는 수신자 직무에 맞춰 강조점을 조정하되 사실·결정 상태·위험은 그대로 유지합니다.

### 실행 모드 — 누가 실행하는가

`process` 모듈은 실행 책임을 `mode`로 구분합니다.

| mode | 실행 주체 |
|---|---|
| `agent_guided` | Agent가 지침에 따라 수행 |
| `agent_action` | Agent가 수행. 사용자 세션 안에서만 실행됨 |
| `native_automation` | Jira Automation 같은 기존 서비스 자동화. Pack에 적는 것만으로는 실행되지 않고, 관리자가 실제 규칙을 적용하고 확인해야 함 |
| `human_review` | 사람의 승인 |
| `template_only` | 양식만 제공 |

`agent_guided`와 `template_only`는 명세에 값만 정의되어 있어, 위 설명은 이름에서 풀어 쓴 요약입니다.

상시 이벤트 알림은 기존 서비스 자동화가 맡습니다. Agent는 세션 안에서 업무 결과 공유, 리뷰 요청, 작업 중 발견한 불일치의 확인 요청을 보냅니다.

<details>
<summary><b>불일치 알림 흐름</b> — Agent가 임의로 고치지 않는다</summary>

<br>

<p align="center">
  <img src="docs/assets/conflict-notification-flow.png" alt="Conflict Notification Flow: 불일치 발견 → 근거 및 담당자 조회 → 승인된 Slack 채널에 확인 요청 → 담당자 확인 후 공식 문서 갱신" width="820">
</p>

Jira·Figma·GitHub·문서가 서로 어긋나면 Agent는 같은 범위·버전·상태인지 먼저 확인하고, 근거 링크와 함께 승인된 Slack 채널에 확인을 요청합니다. 전송 권한이나 사전 승인 규칙이 없으면 초안만 돌려줍니다. 최종 결정은 실제 담당자가 원본 기록을 고쳐서 내립니다.

</details>

### Adaptive Onboarding — 준비된 건 건너뛴다

<p align="center">
  <img src="docs/assets/adaptive-onboarding.png" alt="Adaptive Onboarding 5단계: Process Pack 이식 → Credential Pack 이식(선택) → 누락된 서비스 연결 → 개인 Context 설정 → 검증 및 업무 시작" width="820">
</p>

이미 유효한 연결과 사전 발급된 인증은 다시 묻지 않고, 부족한 항목만 안내합니다. 중단했다가 재시작해도 이어서 진행하며, 기존 개인 설정은 보존합니다. 완료 상태는 숨기지 않고 셋 중 하나로 드러냅니다.

| 상태 | 의미 |
|---|---|
| `READY` | 프로필과 필수 연결 검증 완료. 선택 서비스는 미연결이어도 됨 |
| `PARTIAL` | 필수 연결이 미완료이거나 검증할 수 없음. 가능한 업무는 시작하되 제한 사항을 명시 |
| `NEEDS_REQUIRED_CONNECTION` | 필수 연결 없이는 요청한 업무를 시작할 수 없음 |

### Credential Pack — 비밀값은 따로

```text
user-credential-pack/
├── manifest.json   # 비밀 없는 발급 메타데이터
├── manifest.sig    # 관리자 서명 (Ed25519)
└── payload.age     # 수신자 공개키로 암호화한 JSON (age X25519)
```

- 복호화 키는 Pack에 동봉하지 않고, 복호화와 검증은 로컬 신뢰 코드에서 수행합니다. 모델에는 비밀값을 전달하지 않습니다.
- 자격증명 원문은 OS 보안 저장소에만 두고, 채팅·프로필·로그·Git·Process Pack에는 넣지 않습니다.
- 기존에 정상 동작하는 인증은 자동으로 덮어쓰지 않습니다(`replace_existing`은 `false`만 허용).
- OAuth 로그인과 동의는 Host와 서비스에서 직접 수행하며, 브라우저 세션이나 refresh token을 Pack으로 복제하지 않습니다.
- Credential Pack이 없어도 구조적으로 유효한 Process Pack은 이식할 수 있습니다.

### 회사 업무가 바뀔 때

관리자는 필요한 모듈만 고치고, 직원은 승인된 Pack 전체를 교체합니다.

```mermaid
flowchart LR
    A["변경 요청<br/>관리자 · 업무 담당자"] --> B["후보 작성<br/>기존 Agent"]
    B --> C{"자동 검증<br/>Schema · 참조 · 조건<br/>Scope · Response · 회귀"}
    C -- 실패 --> B
    C -- 통과 --> D["검토 · 승인 · 서명<br/>보호된 Git 경로"]
    D --> E["외부 자동화 검증<br/>Jira 관리자"]
    E --> F["전체 Pack 이식<br/>원자적 활성화"]
    F -. 실패 시 .-> G["이전 활성본 유지"]
```

발행본은 불변 snapshot이고 `release_sequence`가 단조 증가합니다. 이전 상태로 되돌릴 때도 새 번호의 승인 발행본으로 처리합니다. 로컬 Pack 교체가 외부 Jira 규칙을 바꾸거나 되돌리지는 않으므로 외부 자동화는 따로 검증합니다.

## 스펙 직접 돌려보기

플러그인은 아직 없지만, 명세와 예제 Pack은 지금 확인할 수 있습니다.

```bash
git clone https://github.com/Juhwan01/LOOM.git
cd LOOM

python3 -m venv .venv && source .venv/bin/activate
pip install jsonschema

python spec/conformance/check_dsl.py          # Schema · 해시 · 참조 · 순환 · 조건 truth table
python spec/conformance/check_specialists.py  # 직무 · 공식 Subagent 계약
```

```text
PASS fixture schema, hashes, selected references and graph
PASS 8 truth-table cases, unknown/NOT, compound scope
PASS rejected missing module
PASS rejected cycle
...
Fixture remains unsigned/unresolved: not eligible for activation.
```

이 스크립트는 오프라인 참조 검사 예제입니다. 운영용 Validator, 서명 검증, 외부 자동화 검증을 대신하지 않습니다.

### Agent에게 Pack 작성을 맡기려면

[`spec/`](spec/) 폴더를 회사 업무 자료와 함께 Agent에게 주고 이렇게 요청합니다.

> 첨부한 회사 업무 자료를 Protocol과 JSON Schema에 맞는 실제 Pack 파일로 만들어 줘. 회사·팀·프로젝트 규칙, 조건, 의존성, 답변 및 알림 양식을 정의하고 미확정 정보는 별도로 표시해 줘. 검증 결과와 미리보기를 제공하고 관리자 승인 전에는 적용하지 마.

작성 지침은 [`spec/AUTHORING_GUIDE.md`](spec/AUTHORING_GUIDE.md)에 있습니다.

## 로드맵

**완료 — 설계와 명세**

- [x] 상위 아키텍처 설계 (ADR-001 – 142, 이 중 036은 폐기·041은 조건부)
- [x] Process Pack Protocol (계약 `3`) 과 JSON Schema
- [x] Credential Pack Specification
- [x] 선언형 조건 DSL, Pack Maintenance 규칙, 직무·공식 Subagent 확장
- [x] 가상 예제 Pack과 오프라인 참조 검사

**다음 — 설계상 구현 순서**

- [ ] **Plugin & Persona** — Protocol·Schema와 기본 5개 Persona 검토, Pack 이식과 의존성 검증
- [ ] **Onboarding & Context** — 실제 팀·프로젝트 선택, 선호도 적용, 가이드 기반 첫 사용과 재개
- [ ] **MCP & 인증** — 서비스별 연결과 최소 권한 검증, Figma Seat 확인, GitHub 정책 결정
- [ ] **Workflow & 협업** — 직무 간 전달, 불일치 알림, 개인 Skill 공존, 부분 실패 처리
- [ ] **Pilot & 배포** — 직무별 평가, 신규 입사자 무지원 온보딩, 보안·설치 검증

<details>
<summary><b>인수 Gate (G1 – G7)</b></summary>

<br>

| Gate | 통과 조건 |
|---|---|
| **G1 Protocol** | 정상 Pack 통과. 중복·누락·순환·범위 충돌·위험 파일 거부 |
| **G2 Onboarding** | 5개 직무 신규 사용자가 안내만으로 설치·이식·로그인·첫 조회. 중단 후 재개 |
| **G3 Credential** | 잘못된 수신자·만료·변조·무권한 거부. 기존 인증 보존. 나중에 추가 |
| **G4 Scope** | 팀 이동·겸임·프로젝트 변경에서 필수 정책 보존 |
| **G5 Workflow** | Jira 알림과 Agent 확인 요청 구분. 실제 수신자·중복·부분 실패 처리 |
| **G6 Coexistence** | 개인 Skill·MCP·Workspace 미변경. Figma 공식 Plugin 설치·재사용 |
| **G7 Security** | 승인된 출처·데이터 전송·최소 권한·Prompt Injection·비밀값 미노출 |

</details>

<details>
<summary><b>아직 정해지지 않은 것</b></summary>

<br>

| 항목 | 검증·결정 기준 |
|---|---|
| Host / runtime | Claude Code 최소 지원 환경, TS/Go 선택, 설치·reload·Hook 동작 |
| 실제 회사 Pack | 기획 자료 수령 후 팀·Jira·Slack·Figma 매핑 승인 |
| Credential | 공급자 정책, 수신자 키와 신뢰키 배포, OS 저장소 검증 |
| 운영 | 기존 Git 배포·승인·롤백 절차, 외부 자동화 reconciliation |
| 평가 | 직무별 시나리오, 토큰·지연·정확성, 신규 입사자 무지원 Pilot |

</details>

## 문서

| 문서 | 내용 |
|---|---|
| [`spec/README.md`](spec/README.md) | 부속 자료 전체 안내 |
| [`spec/schemas/`](spec/schemas/) | JSON Schema 4개 (Draft 2020-12) — manifest, module, credential manifest, credential payload |
| [`spec/examples/company-pack/`](spec/examples/company-pack/) | 가상 회사의 Process Pack (모듈 27개) |
| [`spec/examples/credential-fixture/`](spec/examples/credential-fixture/) | 비밀값 없는 Credential 구조 예제 |
| [`spec/AUTHORING_GUIDE.md`](spec/AUTHORING_GUIDE.md) | Pack을 작성하는 Agent에게 전달할 지침 |
| [`spec/DSL_AND_MAINTENANCE.md`](spec/DSL_AND_MAINTENANCE.md) | 조건 DSL, 적용 범위, 변경·검증·배포 규칙 |
| [`spec/PERSONA_AND_SPECIALIST.md`](spec/PERSONA_AND_SPECIALIST.md) | 직무와 회사 공식 Subagent 등록 규격 |
| [`spec/conformance.md`](spec/conformance.md) | 구현 후 확인할 인수 테스트 사례 |

## 알아둘 점

- Process Pack Protocol과 Credential Pack은 이 프로젝트의 **자체 명세**입니다. 산업 표준이나 공급자 공식 기능이 아닙니다.
- 예제의 조직·프로젝트·리소스 ID는 모두 가상입니다. 예제 Pack은 서명이 없고 `unresolved` 항목이 있어 활성화할 수 없습니다.
- Host의 도구 제한과 Hook은 로컬 악성 사용자에 대한 보안 경계가 아닙니다. 권한은 원본 서비스에서 강제됩니다.
- 회사 관리 계정에서 사용자별 GitHub Read-only 자격증명을 발급하는 경로는 공급자 정책·계약·보안 승인이 확인되기 전까지 비활성입니다.
- 설계는 문서 수준에서 확정한 것이며, 실제 회사 Pack·보안 정책·Host 환경 검증은 구현과 Pilot에서 이루어집니다.

## 피드백

설계에 대한 질문과 의견은 [Issues](https://github.com/Juhwan01/LOOM/issues)로 남겨 주세요.

## 라이선스

[Apache License 2.0](LICENSE)
