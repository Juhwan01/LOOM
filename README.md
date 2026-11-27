<div align="center">

<img src="docs/assets/loom-banner.svg" alt="LOOM — Weave your agents into your organization" width="100%">

<br>

**English** · [한국어](README.ko.md)

<br>

**A Claude Code plugin that lets everyone keep their own agent and weaves only the company's official work touchpoints into a single standard**

<br>

![status](https://img.shields.io/badge/status-design%20%26%20spec-e9b949?style=flat-square)
![host](https://img.shields.io/badge/host-Claude%20Code-245063?style=flat-square)
![protocol](https://img.shields.io/badge/Process%20Pack%20protocol-3-2aa198?style=flat-square)
![adrs](https://img.shields.io/badge/ADRs-001%E2%80%93142-5f7f8c?style=flat-square)
![license](https://img.shields.io/badge/license-Apache--2.0-3b6ea5?style=flat-square)

[Overview](#what-is-loom) · [Architecture](#architecture) · [Core concepts](#core-concepts) · [Try the spec](#try-the-spec) · [Roadmap](#roadmap) · [Documentation](#documentation)

</div>

> [!IMPORTANT]
> **LOOM is at the design and specification stage.** There is no installable plugin yet.
> This repository holds the companion resources of the Pack specifications: JSON Schemas, a fictional example Pack, authoring guides, and offline validation scripts. See the [roadmap](#roadmap) for implementation progress.

## What is LOOM?

LOOM is a local plugin that helps people inside a company carry out company work **with the agent and LLM they already use**. It has three goals.

1. The agent understands the **decision criteria of the user's role**.
2. The agent follows the company's **shared work standards**.
3. Different roles share **the same facts**.

To get there, LOOM separates the part that never changes, the part that differs per company, and the secrets into three pieces.

| Piece | What it is | Who manages it |
|---|---|---|
| **Core** | The fixed plugin. It loads, validates and selects approved Packs and composes context. It hardcodes no company rules. | Plugin distribution |
| **Process Pack** | A declarative JSON bundle of company policies, roles, processes, templates and connection requirements. It holds no secrets. | Approved and signed by an admin (any agent can author it) |
| **Credential Pack** | An **optional** file that delivers pre-issued, per-user credentials in encrypted form | Issued by an admin, received per user |

As an analogy: Core is the frame of the house, the Process Pack is the furniture and house rules, and the Credential Pack is the door key, delivered safely.

### What it does and does not do

| LOOM does | LOOM does not |
|---|---|
| Keep the user's agent as the top-level orchestrator | Run a central orchestrator, an always-on server, or its own LLM serving |
| Standardize the official touchpoints: documents, work records, handoffs, approvals, notifications | Change or enforce personal skills, workspaces, `CLAUDE.md`, or the order of work |
| Use the source services' own search plus Grep, Git and LSP | Add a dedicated RAG, vector DB, graph DB, or embedding pipeline |
| Swap company rules as declarative data (Packs) | Ship a DSL that runs arbitrary code, or a general workflow engine |
| Reuse the host's session, compaction and subagent features | Build its own agent harness or long-term memory engine |

## Architecture

<p align="center">
  <img src="docs/assets/architecture-overview.en.svg" alt="LOOM system architecture: admin-provided Packs → Adaptive Onboarding → Fixed Plugin Core → Personal Agent → parallel tool use → official company touchpoints" width="820">
</p>

The company's work definition (Process Pack) and the user's credentials (Credential Pack) are delivered separately, and the agent calls tools directly. LOOM reuses the company's existing Git repository and Jira Automation; an always-on server of its own is out of scope.

| Boundary | Responsibility |
|---|---|
| **Process Pack** | Company policies, roles, processes, templates, guides, connection requirements |
| **Credential Pack** | Credentials that can be issued per user; encrypted for import, then stored separately |
| **Core** | Loads, validates and selects approved Packs |
| **Host / MCP** | Personal reasoning, native tools, direct calls to official MCPs. Source-service permissions apply unchanged |

### Independent lifecycles

Core, the Process Pack, the Credential Pack and the user profile each change on their own. When one changes, the others are not reinstalled.

| When this happens | What changes | What stays |
|---|---|---|
| Company process changes | The new approved Pack is validated and replaced as a whole | Valid credentials, personal skills, the profile (only entries that referenced a deleted team or role are re-selected) |
| Team move | Profile update, scope recalculation, re-verification of credential permissions | The plugin and Pack (no reinstall), personal skills. The persona can be kept too |
| Token expiry or revocation | Only that connection is restricted and re-authenticated | The Pack, other connections |
| Token issued later | Import an additional Credential → verify real access → enable the capability | The Process Pack (no reinstall) |
| Personal skill changes | Changed freely in the personal workspace | The company Pack |

<details>
<summary><b>Unified Lightweight MCP</b> — how tools connect</summary>

<br>

<p align="center">
  <img src="docs/assets/unified-mcp.en.svg" alt="Unified Lightweight MCP: Agent Host / MCP Client → Common Core → Service Adapters → Source Services" width="820">
</p>

GitHub, Jira, Slack and documents sit behind one lightweight local MCP (modular monolith + adapters), while the host connects to Figma's official remote MCP directly. No separate LLM inference or semantic search pipeline is included.

| Adapter | Read | Write / Notify |
|---|---|---|
| GitHub | `search_code` `get_file` `get_pr` `get_diff` | `create_pr` `add_pr_comment` |
| Jira | `search_issues` `get_issue` `get_linked_issues` `discover_projects` | `create_issue` `update_issue` `transition_issue` `add_comment` |
| Slack | `search_messages` `get_thread` `find_channel` | `send_message` `reply_thread` |
| Docs / API | `get_structure` `get_section` `find_endpoint` `get_schema` | `validate_document` `publish_document` |

Tool names are design examples. When a local repository exists, the host's Grep, Git and Read come first.

</details>

<details>
<summary><b>Designed deployment layout</b> — plugin and user data</summary>

<br>

```text
company-plugin/                  # fixed Core distribution
├── .claude-plugin/plugin.json
├── .mcp.json
├── skills/{setup,help,connections,company-process,pack-maintenance,pack-import}/SKILL.md
├── hooks/hooks.json
├── core/{pack,scope,context,profile,capability,response}/
├── mcp-server/{core,auth,adapters,dist}/
└── schemas/  tests/

user-data/                       # outside the install cache
├── process-packs/<pack-id>/<digest>/
├── active-pack.json
├── profile.json  setup-state.json
└── credential-index.json        # references only, no secrets

OS secure credential store       # the actual credentials
```

Directory and skill names are design-stage examples and may change during implementation.

</details>

## Core concepts

Everything below is behavior defined by the specification. Nothing implements it yet.

### Process Pack — company rules as data

A Process Pack is a UTF-8 JSON bundle: one `manifest.json` and many `modules/<id>.json`. Every module declares a stable ID, the scope it applies to, an owner, and its dependencies.

```jsonc
{
  "id": "skill.handoff",
  "kind": "skill",
  "scope": { "type": "company" },
  "owner": "example-process-owner",
  "required": ["policy.common"],
  "optional": [],
  "data": { /* strict field contract per kind */ }
}
```

There are 13 module kinds.

| Group | kind | What it holds |
|---|---|---|
| Organization | `organization` `role` `project` `guide` | Team catalog, role perspectives, project resource links, onboarding guides |
| Rules | `policy` `process` `notification` | Policy rules (declared mandatory or not), official touchpoints and their execution mode, notification policies |
| Deliverables | `skill` `response` `template` | Declarative instructions, field contracts for official results, presentation formats |
| Connections | `connection` `mapping` | Service connection requirements, mappings for Jira statuses/fields and Slack channels |
| Delegation | `specialist-agent` | Declaration of an official, read-only company subagent (optional) |

The rules are simple.

- **Integrity** — `manifest.json` records the SHA-256 of every module, and a production release carries an Ed25519 signature (`manifest.sig`).
- **No execution** — a Pack cannot contain executable code, hooks, MCP configuration, or secrets.
- **No guessing** — unconfirmed Jira statuses, channels and IDs are never invented; they are recorded in `unresolved[]`. A single `blocking: true` entry keeps the Pack a candidate that cannot be activated.
- **Explicit dependencies** — references are declared in `required` / `optional`; references that are missing, duplicated, cyclic or scope-mismatched are rejected.

A Pack needs no dedicated builder service. Any agent can author one from the specification and the company's materials.

<p align="center">
  <img src="docs/assets/pack-authoring-flow.en.svg" alt="Pack authoring and distribution: company materials + standalone Protocol → any authoring agent → admin review and validation → approved Pack distribution" width="820">
</p>

<details>
<summary><b>Condition DSL</b> — act only when certain</summary>

<br>

A `process` module expresses compound conditions with `condition` and `fact_bindings`. This excerpt comes from the [example Pack](spec/examples/company-pack/modules/process.handoff.json).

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

Evaluation uses three-valued logic. A missing value or a type mismatch yields `unknown`.

| Result | Behavior |
|---|---|
| `true` | The official action may run (approval, access rights, recipients and duplicate checks are verified separately) |
| `false` | Skipped |
| `unknown` | Held or turned into a draft, with a confirmation request |

Only `eq` / `ne` / `in` comparisons and `all` / `any` / `not` combinators are supported. Arbitrary code, expressions and dynamically added tools are not allowed. The full rules are in [`spec/DSL_AND_MAINTENANCE.md`](spec/DSL_AND_MAINTENANCE.md) (Korean).

</details>

### Scope — which rules apply to whom

| Scope | Applies to |
|---|---|
| **Company** | Official company-wide rules |
| **Team** | The team that owns the current work, or an explicitly designated team |
| **Project** | The approved project mapping of the current work |
| **Role** | Role perspectives and official handoff standards |
| **User** | The personal profile and personal skills. Never overrides official rules |

Team, Project and Role modules can point at a parent module with `override_of` and redefine only the fields that parent opened through `overridable_fields`. Mandatory policies cannot be overridden, and the User scope does not override official rules. After a team move, only the profile is edited and the scope is recalculated on the next piece of work.

> [!NOTE]
> Scope and persona are **conditions for choosing which rules apply**, not a security ACL. Real access rights are always decided by the source service.

### Persona — a perspective, not a tone of voice

A persona defines how the person in a role looks at work and what they are responsible for judging. The five default roles are examples; a company can add roles by adding `role` modules to its Process Pack (the example Pack includes QA).

| Persona | Mission | Main perspectives |
|---|---|---|
| **Designer** | A consistent product experience | User journeys, accessibility, design system, error/loading/empty states |
| **Product Planner** | Turn goals into actionable requirements | User problems, policy, exceptions, priorities, acceptance criteria |
| **Backend Engineer** | Reliable service implementation | API contracts, data integrity, concurrency, security, backward compatibility |
| **Frontend Engineer** | Turn requirements and design into UI | Components, state management, types, accessibility, API integration |
| **AI Engineer** | Useful, verifiable AI systems | Model fit, context, evaluation, cost and latency, fallback |

The core perspective of the primary role loads at session start; secondary roles and detailed instructions load only when needed. When work affects another role, a review from that perspective is added. When results are handed over, the emphasis is adapted to the recipient's role while facts, decision status and risks stay intact.

### Execution modes — who runs it

A `process` module assigns execution responsibility through `mode`.

| mode | Who executes |
|---|---|
| `agent_guided` | The agent, following the instructions |
| `agent_action` | The agent. Runs only inside the user's session |
| `native_automation` | Existing service automation such as Jira Automation. Writing it in a Pack does not make it run; an admin must apply and verify the real rule |
| `human_review` | A person's approval |
| `template_only` | Provides the template only |

The specification defines `agent_guided` and `template_only` as values only, so the descriptions above are paraphrases inferred from the names alone.

Always-on event notifications are left to existing service automation. Inside a session, the agent shares work results, requests reviews, and asks for confirmation of mismatches it finds along the way.

<details>
<summary><b>Conflict notification flow</b> — the agent does not fix things on its own</summary>

<br>

<p align="center">
  <img src="docs/assets/conflict-notification-flow.en.svg" alt="Conflict notification flow: mismatch found → look up evidence and owners → confirmation request to an approved Slack channel → owner confirms and the official document is updated" width="820">
</p>

When Jira, Figma, GitHub and documents disagree, the agent first checks that it is comparing the same scope, version and state, then asks for confirmation in an approved Slack channel with links to the evidence. Without send permission or a pre-approval rule, it returns a draft only. The final decision is made by the actual owner, who updates the source record.

</details>

### Adaptive Onboarding — skip what is already in place

<p align="center">
  <img src="docs/assets/adaptive-onboarding.en.svg" alt="Adaptive Onboarding in five steps: import the Process Pack → import a Credential Pack (optional) → connect missing services → set up personal context → verify and start working" width="820">
</p>

Connections that are already valid and credentials that were issued in advance are not asked for again; only the missing items are guided. Setup resumes after an interruption or restart and preserves existing personal settings. The outcome is never hidden — it is one of three states.

| State | Meaning |
|---|---|
| `READY` | Profile and required connections verified. Optional services may be unconnected |
| `PARTIAL` | A required connection is incomplete or cannot be verified. Whatever work is possible can start, with the limitations stated |
| `NEEDS_REQUIRED_CONNECTION` | The requested work cannot start without a required connection |

### Credential Pack — secrets travel separately

```text
user-credential-pack/
├── manifest.json   # issuance metadata, no secrets
├── manifest.sig    # admin signature (Ed25519)
└── payload.age     # JSON encrypted to the recipient's public key (age X25519)
```

- The decryption key is never shipped in the Pack. Decryption and verification run in local trusted code, and secrets are not passed to the model.
- Raw credentials live only in the OS secure store, never in chat, the profile, logs, Git, or the Process Pack.
- A working existing credential is never overwritten automatically (`replace_existing` only allows `false`).
- OAuth login and consent happen directly in the host and the service. Browser sessions and refresh tokens are not copied into a Pack.
- A structurally valid Process Pack can be imported without any Credential Pack.

### When company work changes

Admins edit only the modules that need to change; employees replace the whole approved Pack.

```mermaid
flowchart LR
    A["Change request<br/>admin · work owner"] --> B["Candidate authored<br/>by an existing agent"]
    B --> C{"Automated validation<br/>schema · references · conditions<br/>scope · response · regression"}
    C -- fail --> B
    C -- pass --> D["Review · approval · signature<br/>protected Git path"]
    D --> E["External automation check<br/>Jira admin"]
    E --> F["Whole-Pack import<br/>atomic activation"]
    F -. on failure .-> G["Previous active Pack kept"]
```

A release is an immutable snapshot and its `release_sequence` increases monotonically. Going back to an earlier state is also done as a new approved release with a new number. Replacing the local Pack does not change or roll back external Jira rules, so external automation is verified separately.

## Try the spec

There is no plugin yet, but the specification and the example Pack can be checked today.

```bash
git clone https://github.com/Juhwan01/LOOM.git
cd LOOM

python3 -m venv .venv && source .venv/bin/activate
pip install jsonschema

python spec/conformance/check_dsl.py          # schema · hashes · references · cycles · condition truth table
python spec/conformance/check_specialists.py  # role and official subagent contracts
```

```text
PASS fixture schema, hashes, selected references and graph
PASS 8 truth-table cases, unknown/NOT, compound scope
PASS rejected missing module
PASS rejected cycle
...
Fixture remains unsigned/unresolved: not eligible for activation.
```

These scripts are offline reference checks. They do not replace a production validator, signature verification, or verification of external automation.

### Asking an agent to author a Pack

Give an agent the [`spec/`](spec/) folder together with your company's work materials, and ask something like this.

> Turn the attached company work materials into real Pack files that follow the Protocol and the JSON Schemas. Define company, team and project rules, conditions, dependencies, and response and notification formats, and mark unconfirmed information separately. Provide validation results and a preview, and do not apply anything before an admin approves.

Authoring instructions are in [`spec/AUTHORING_GUIDE.md`](spec/AUTHORING_GUIDE.md) (Korean).

## Roadmap

**Done — design and specification**

- [x] High-level architecture design (ADR-001 – 142; 036 is retired and 041 is conditional)
- [x] Process Pack Protocol (contract `3`) and JSON Schemas
- [x] Credential Pack Specification
- [x] Declarative condition DSL, Pack Maintenance rules, role and official subagent extension
- [x] Fictional example Pack and offline reference checks

**Next — implementation order in the design**

- [ ] **Plugin & Persona** — review the Protocol, Schemas and five default personas; Pack import and dependency validation
- [ ] **Onboarding & Context** — real team and project selection, preferences applied, guided first use and resume
- [ ] **MCP & authentication** — per-service connections and least-privilege checks, Figma seat check, GitHub policy decision
- [ ] **Workflow & collaboration** — cross-role handoff, mismatch notifications, coexistence with personal skills, partial-failure handling
- [ ] **Pilot & rollout** — per-role evaluation, unassisted onboarding for new hires, security and installation checks

<details>
<summary><b>Acceptance gates (G1 – G7)</b></summary>

<br>

| Gate | Pass condition |
|---|---|
| **G1 Protocol** | A valid Pack passes. Duplicates, missing references, cycles, scope conflicts and dangerous files are rejected |
| **G2 Onboarding** | New users in all five roles install, import, log in and run a first query from the guidance alone. Resume after interruption |
| **G3 Credential** | Wrong recipient, expired, tampered or unauthorized Packs are rejected. Existing credentials preserved. Later additions work |
| **G4 Scope** | Mandatory policies preserved across team moves, dual roles and project changes |
| **G5 Workflow** | Jira notifications distinguished from agent confirmation requests. Real recipients, duplicates and partial failures handled |
| **G6 Coexistence** | Personal skills, MCPs and workspaces untouched. Official Figma plugin installed or reused |
| **G7 Security** | Approved sources, data transfer, least privilege, prompt injection, no secret exposure |

</details>

<details>
<summary><b>Not decided yet</b></summary>

<br>

| Item | What will decide it |
|---|---|
| Host / runtime | Minimum supported Claude Code environment, TS or Go, install/reload/hook behavior |
| A real company Pack | Approval of team, Jira, Slack and Figma mappings once planning materials arrive |
| Credentials | Provider policies, distribution of recipient and trust keys, OS store verification |
| Operations | Existing Git deployment, approval and rollback procedures; reconciliation of external automation |
| Evaluation | Per-role scenarios, tokens/latency/accuracy, unassisted pilot with new hires |

</details>

## Documentation

The files under `spec/` are currently written in Korean.

| Document | Contents |
|---|---|
| [`spec/README.md`](spec/README.md) | Guide to the companion resources |
| [`spec/schemas/`](spec/schemas/) | Four JSON Schemas (Draft 2020-12) — manifest, module, credential manifest, credential payload |
| [`spec/examples/company-pack/`](spec/examples/company-pack/) | Process Pack of a fictional company (27 modules) |
| [`spec/examples/credential-fixture/`](spec/examples/credential-fixture/) | Credential structure example with no secrets |
| [`spec/AUTHORING_GUIDE.md`](spec/AUTHORING_GUIDE.md) | Instructions to hand to an agent that authors a Pack |
| [`spec/DSL_AND_MAINTENANCE.md`](spec/DSL_AND_MAINTENANCE.md) | Condition DSL, applicable scope, change/validation/release rules |
| [`spec/PERSONA_AND_SPECIALIST.md`](spec/PERSONA_AND_SPECIALIST.md) | Registration format for roles and official company subagents |
| [`spec/conformance.md`](spec/conformance.md) | Acceptance test cases to check after implementation |

## Good to know

- The Process Pack Protocol and the Credential Pack are **this project's own specifications**. They are not an industry standard or an official vendor feature.
- Every organization, project and resource ID in the examples is fictional. The example Pack is unsigned and has `unresolved` entries, so it cannot be activated.
- The host's tool restrictions and hooks are not a security boundary against a malicious local user. Permissions are enforced by the source services.
- The path where a company-managed account issues per-user read-only GitHub credentials stays disabled until provider policy, contract and security approval are confirmed.
- The design is settled at the document level. A real company Pack, security policy and the host environment will be validated during implementation and the pilot.

## Feedback

Questions and comments on the design are welcome in [Issues](https://github.com/Juhwan01/LOOM/issues).

## License

[Apache License 2.0](LICENSE)
