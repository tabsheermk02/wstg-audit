---
name: wstg-audit
description: Autonomous polyglot security auditor for OWASP WSTG v4.2/v5 and OWASP Top 10 for LLMs. Use when asked to audit authentication, authorization (BOLA/IDOR), API trust boundaries, Gateway-to-Service exposure, AST taint tracking, prompt injection, or full WSTG compliance.
---

# OWASP WSTG Autonomous Security Audit Skill (v2.0)

This skill equips the agent to conduct exhaustive, methodology-driven application security audits adhering to the **OWASP Web Security Testing Guide (WSTG v4.2 / v5)** and the **OWASP Top 10 for LLMs / GenAI (2025)** across multiple technology stacks.

It provides a native, zero-dependency polyglot surface mapping engine, pluggable gateway ingress drivers, AST-level taint/data-flow analysis, and deep agentic code verification across **Gateway $\rightarrow$ Microservice trust boundaries**.

---

## Supported Stacks & Framework Parsers

| Stack | Parsers & Frameworks Supported | Security & Auth Context Analyzed |
|---|---|---|
| **Python** | FastAPI, Django REST Framework, Flask | AST route extraction, `APIRouter(prefix, dependencies)`, decorator `dependencies=[Depends(...)]`, `Annotated[..., Depends(...)]`, exclusion of non-auth DB sessions, **AST Taint Tracking down to dangerous sinks** |
| **TypeScript / JS** | NestJS, Express.js, Next.js App Router (`route.ts`) | Automatic NestJS `APP_GUARD` global security discovery, class-level `@Controller` prefixes & `@UseGuards()`, `@Public()` opt-out detection, method `@UseGuards()`, Express router middleware mounting |
| **Go** | Gin, Chi, Fiber, standard `net/http` | Grouped routes (`r.Group`), prefix inheritance, middleware inheritance (`group.Use(...)`), route verbs (`r.GET`, `r.POST`) |
| **Java / Kotlin** | Spring Boot | `@RestController`, class & method `@RequestMapping`, `@GetMapping`, `@PostMapping`, class & method `@PreAuthorize`, `@Secured`, `@RolesAllowed` |
| **Non-REST** | WebSockets, GCP Pub/Sub, RabbitMQ, Kafka, Celery | WebSocket handshake authentication (`@router.websocket`, `socket.io`, `ws.on('connection')`), async subscriber message payload validation |
| **AI / GenAI** | OpenAI (Chat & Responses), Anthropic, Gemini, LangChain, LiteLLM, Vercel AI SDK | `LLM01` (Prompt Injection), `LLM02` (Insecure Output), `LLM06` (Excessive Agency), `LLM08` (Unscoped RAG), `LLM10` (Unbounded Consumption / Max Tokens) |

---

## Pluggable Gateway & Ingress Discovery Drivers

The surface analyzer automatically discovers perimeter gateways to differentiate externally exposed routes from private microservice routes using modular drivers:

1. **`FastAPIRouteMappingDriver`:** Discovers `RouteMapping(public_prefix, service_name, target_prefix=...)` in gateway dispatchers (e.g. `container.py`).
2. **`NginxGatewayDriver`:** Parses `location <prefix> { proxy_pass http://<service>; }` reverse proxy rules in `.conf` files.
3. **`EnvoyGatewayDriver`:** Parses Envoy routing tables (`route_config`, `virtual_hosts`, `prefix: ...`, `cluster: ...`).
4. **`KubernetesIngressDriver`:** Parses Kubernetes `Ingress` and Gateway API `HTTPRoute` YAML manifests.
5. **`TraefikGatewayDriver`:** Parses Traefik dynamic routing rules (`PathPrefix(...)` and service declarations).
6. **`ExpressNestMountDriver`:** Parses NestJS `app.setGlobalPrefix('...')` and Express `app.use('/prefix', router)`.

---

## AST Function-Level Taint & Data-Flow Tracking

The Python surface engine includes an intra-procedural AST taint tracker that models untrusted parameters flowing down to dangerous sinks:

* **`WSTG-INPV-05` (SQL Injection):** Tracks parameters reaching `cursor.execute()`, `session.execute(text(...))`, or raw queries constructed via f-strings or string concatenation with SQL keywords.
* **`WSTG-INPV-12` (Command Injection):** Detects untrusted parameters flowing into `subprocess.run()`, `subprocess.Popen()`, `os.system()`, or `os.popen()` (with special escalation on `shell=True`).
* **`WSTG-INPV-12` (Path Traversal):** Identifies file path variables reaching `open()`, `aiofiles.open()`, `os.remove()`, or `FileResponse()` without safe path resolution (`.resolve()`).
* **`WSTG-INPV-11` (Code Injection):** Flags parameters reaching `eval()`, `exec()`, or `compile()`.
* **`WSTG-INPV-15` (Insecure Deserialization):** Flags untrusted data reaching `pickle.loads()`, `yaml.load()` (without `SafeLoader`), or `marshal.loads()`.
* **`WSTG-INPV-16` (SSRF):** Identifies parameters reaching outbound HTTP client requests (`requests.get`, `httpx.post`, `urllib.request.urlopen`).
* **`WSTG-ATHZ-02` (Arbitrary Storage Signed URL Exposure):** Tracks caller-supplied object keys reaching `generate_presigned_url` or `signed_url` without ownership verification.

---

## Audit Execution Profiles & Differential Auditing

The skill supports three operational profiles and Git diff-aware incremental auditing:

| Profile | Scope & Strategy | Execution Commands |
|---|---|---|
| **`quick`** | Fast perimeter pass: gateway routing, public unauthenticated routes, and immediate taint flaws. Skips full AST tracing for internal services. | `python scripts/map_surface.py . .wstg-audit/surface_map.json` |
| **`standard`** (Default) | Full 12 WSTG domains + GenAI Top 10: complete AST surface scan, taint tracking down to sinks, and Invariant Critic evaluation. | `python scripts/map_surface.py . ... && python scripts/run_critic.py . ...` |
| **`deep`** | Exhaustive adversarial pass: complete AST taint, WebSocket/PubSub consumers, multi-step **A $\rightarrow$ B $\rightarrow$ C exploit chaining**, and full blue-team refutation. | `python scripts/chain_exploits.py ...` |
| **`--diff` (Incremental)** | Differential PR / Commit audit: uses `scripts/diff_ledger.py` to audit only modified files, carrying forward untouched findings. | `python scripts/diff_ledger.py . --base-ref origin/main` |

---

## Operating Modes

- **Guidance Mode (Default for Q&A / Single-File Reviews):** If the user asks a security question, a focused PR check, or how to fix a specific endpoint, answer directly in read-only mode without creating `.wstg-audit/` directories or running the full 5-phase pipeline.
- **Full Audit Mode:** Use the complete 5-phase workflow below when the user explicitly requests a codebase security audit, pen-test prep, or compliance report.

## Safety & Execution Boundaries (Mandatory)

1. **Read-Only Default:** Repository auditing defaults to static source and configuration inspection. Never execute untrusted target code or modify target source files without explicit user approval.
2. **Authorization Required:** Never run active dynamic testing or exploit payloads against external or production systems without explicit authorization.
3. **No Production Data Modification:** Any optional dynamic verification must target isolated local or staging environments using synthetic test accounts.
4. **Separate Patch Approval:** Remediations are proposed in reports/diffs and require explicit developer approval before being applied.

---

## The 5-Phase Audit Workflow

```
[Phase 0: Repository Intelligence & Applicability (discover.py)]
                        │  (loads only relevant modules/*)
                        ▼
[Phase 1: Polyglot Surface, Gateway & Taint Mapping (map_surface.py)]
                        │
                        ▼
[Phase 2: Optional Static Pre-Filter (Semgrep)]
                        │
                        ▼
[Phase 3: Deep Logic & Invariant Verification (CRITIC_MODE)]
                        │
                        ▼
[Phase 4: Validation, 6-State Coverage Ledger & SARIF/Markdown Report]
```

All run outputs are written to the `.wstg-audit/` directory to prevent repository root clutter.

---

### Phase 0: Repository Intelligence & Applicability
Run the zero-dependency fingerprinting engine first:
```bash
python .agents/skills/wstg-audit/scripts/discover.py . --out .wstg-audit/repo_profile.json
```
Read `.wstg-audit/repo_profile.json` and **only load the `recommended_modules`** (e.g., `modules/frontend/SKILL.md`, `modules/infrastructure/SKILL.md`, `modules/web-api/SKILL.md`). Domains marked `NOT_APPLICABLE` are automatically skipped to avoid false missing-control claims and unnecessary token usage.

> **Pure LLM Subagent Reading Fallback (Unsupported Stacks):** Check `coverage_accounting.unsupported_language_files` in `.wstg-audit/surface_map.json`. If the repository contains unsupported languages (e.g., C/C++, Rust, PHP, Ruby, C#) or oversized/custom files skipped by static parsers, delegate those paths to `research` subagents for pure LLM semantic reading so they are never silently ignored.

---

### Phase 1: Polyglot Surface, Gateway & Taint Mapping
Run the surface analyzer across the repository:
```bash
python .agents/skills/wstg-audit/scripts/map_surface.py . .wstg-audit/surface_map.json
```
The script performs:
1. **Pluggable Gateway Discovery:** Distinguishes externally exposed routes from internal microservice routes.
2. **Framework Auth Inheritance:** Discovers NestJS `APP_GUARD`, class-level `@UseGuards()`, and Go router group middleware.
3. **AST Taint Tracking:** Surfaces dangerous sinks receiving tainted route inputs.
4. **Non-REST Entrypoint Scan:** Audits WebSockets and async Pub/Sub event consumers.
5. **AI Surface Scan:** Checks LLM client calls for `max_tokens`, client timeouts, direct prompt string interpolations, and unscoped vector database similarity searches.

---

### Phase 2: Optional Static Pre-Filter (Semgrep Accelerator)
If Semgrep CLI or Docker is installed locally, run the fast pre-filter to triage static pattern matches:
```bash
python .agents/skills/wstg-audit/scripts/run_prefilter.py . .wstg-audit/prefilter_candidates.json
```
*Note: If Semgrep is not installed, skip this step. Phase 1 and Phase 3 provide full independent AST coverage with zero external dependencies.*

---

### Phase 3: Deep Invariant Verification & Adversarial Refutation

During Phase 3, the agent reviews candidates against the 5 critical WSTG domains and the deep attack guides in `references/attack_guides/`:
- `references/attack_guides/web_protocol_and_auth.md` (JWT algorithm confusion, `kid`/`jku` injection, cache deception, CSRF, OAuth PKCE, session invalidation).
- `references/attack_guides/data_isolation_and_tenancy.md` (BOLA/IDOR, tenant boundaries, Redis keyspace collision, soft-delete leaks, internal header spoofing).
- `references/attack_guides/exploit_chains_and_bypasses.md` (A->B->C exploit chaining, SSRF IP obfuscation, path desynchronization, 7-Question Gate).

#### The 7-Question Exploitability Gate (Theoretical Bug Filter)
Before presenting any finding, verify that it passes the 7-Question Gate:
1. **Concrete Harm:** Does this allow stealing money, dumping confidential PII, taking over accounts, executing code, or breaking business continuity?
2. **Attacker Perspective:** Can a remote attacker initiate this without requiring the victim to perform bizarre or unreasonable actions?
3. **Reachable Surface:** Is the endpoint exposed through the perimeter gateway, or is it isolated to private internal cluster loopback?
4. **No Dead Code:** Is the handler actively wired into the application router, or is it orphaned/deprecated code?
5. **Mitigation Absence:** Did the Invariant Critic verify that no upstream middleware or database constraint neutralizes the flow?
6. **Precondition Realism:** Does exploitation require fewer than 3 independent, controllable preconditions?
7. **Demonstrated Trace:** Is there an unbroken execution path from entrypoint to sink with verified source citations?

If any answer is **NO**, the finding must NOT be marked `confirmed`.

#### Multi-Step Exploit Chaining (`scripts/chain_exploits.py`)
Run the exploit chaining engine to detect compound attacks where individually moderate findings combine into a critical compromise:
```bash
python .agents/skills/wstg-audit/scripts/chain_exploits.py .wstg-audit/verified_findings.json --apply-chains
```

#### The Adversarial Refutation Protocol (`CRITIC_MODE`)
To eliminate confirmation bias in single-agent auditing, candidate findings must pass through an active **Blue-Team Falsification Filter** before promotion to `confirmed`:

> **Prime Mandate:** Assume every candidate finding is a **FALSE POSITIVE** until you have thoroughly inspected upstream gateways, ASGI/WSGI middlewares, DTO schema boundaries, and ORM persistence constraints.

The auditor agent must invoke the **Invariant Critic** through either of two execution modes:

##### 1. Programmatic Automated Falsification Engine (CLI)
Run the automated invariant critic engine across all candidates:
```bash
python .agents/skills/wstg-audit/scripts/run_critic.py . .wstg-audit/verified_findings.json --apply-verdicts --out-critic .wstg-audit/critic_verdict.json
```
The critic checks the 5 defense vectors deterministically:
1. **Vector 1: Upstream Gateway & Reverse Proxy Rewrites:** Checks if the route is exposed through `RouteMapping`, Nginx, or Envoy, and whether the mapping binds a gateway-level auth guard.
2. **Vector 2: Pipeline Middlewares & Request Interceptors:** Inspects `app.py` for global JWT/auth middlewares, client-header sanitizers, or security interceptors.
3. **Vector 3: Framework DTO, Schema & Type Boundaries:** Verifies whether the controller binds auth dependencies (`Depends(get_current_user)`, `@UseGuards()`) or whether strict Pydantic/DTO typing neutralizes injection.
4. **Vector 4: Data Layer, ORM & Persistence Constraints:** Inspects the sink for ORM parameterization (`session.execute(text(...), params)`), preventing SQL injection.
5. **Vector 5: Intra-Procedural Invariants & Downstream Authorization:** Traces use cases for internal tenant verification (`tenant_id == current_user.tenant_id`) or distributed locking.

##### 2. Subagent Blue-Team Delegation
For complex business logic or multi-tenant flows, define and launch the dedicated **Invariant Critic Subagent** (`agents/invariant-critic.md`):
```python
critic_id = invoke_subagent(
    TypeName="research",
    Role="Adversarial Invariant Critic",
    Prompt="Mandate: DISPROVE candidate finding [WSTG-ATHZ-02]. Search upstream middlewares, ORM parameterization, and service authorization to find mitigating controls."
)
```

*Disposition States:*
- `confirmed`: Invariant failure is unbroken from Entrypoint to Sink. The candidate survived all 5 falsification attempts with zero mitigating controls discovered.
- `needs-validation`: Code flaw verified, but decisive exploitability depends on an unobserved production fact (e.g. edge WAF, cloud IAM).
- `suppressed`: Refuted. An architectural defense neutralizes the risk (record refutation evidence and vector).

#### Verification Contract (`.wstg-audit/verified_findings.json`)
Every verified finding must strictly follow the invariant schema:
```json
{
  "audited_domains": ["WSTG-ATHZ", "WSTG-ATHN", "OWASP-LLM"],
  "findings": [
    {
      "wstg_code": "WSTG-ATHZ-02",
      "severity": "CRITICAL",
      "status": "confirmed",
      "title": "Unauthenticated Administrative User Creation via Public Decorator",
      "description": "Endpoint POST / is decorated with @Public(), bypassing the global AuthGuard and allowing anonymous callers to create admin users.",
      "root_cause": "Missing role verification and explicit bypass of global JWT guard via @Public() decorator.",
      "intended_behavior": "Only authenticated callers with SUPER_ADMIN role should be permitted to register administrative accounts.",
      "file": "api/libs/admin/src/eworx_users/eworx_users.controller.ts",
      "line": 101,
      "conditions": [
        "Global AuthGuard configured in app.module.ts",
        "@Public() metadata overrides execution context in AuthGuard.canActivate()"
      ],
      "trace": [
        { "kind": "entrypoint", "file": "api/libs/admin/src/eworx_users/eworx_users.controller.ts", "line": 101, "scope": "create", "description": "POST / decorated with @Public()" },
        { "kind": "sink", "file": "api/libs/admin/src/eworx_users/eworx_users.service.ts", "line": 34, "scope": "create", "description": "Persists admin user in MongoDB without auth check" }
      ],
      "poc_language": "http",
      "proof_of_concept": "POST / HTTP/1.1\\nHost: target\\nContent-Type: application/json\\n\\n{\"email\":\"attacker@evil.com\",\"role\":\"admin\"}",
      "remediation": "Remove @Public() decorator and enforce @UseGuards(RolesGuard) with @Roles(Role.SUPER_ADMIN).",
      "regression_test": "expect(request(app).post('/users').send({role: 'admin'})).rejects.toHaveProperty('status', 401);",
      "critic_falsification": {
        "verdict": "CONFIRMED",
        "adversarial_status": "SURVIVED_FALSIFICATION",
        "falsification_attempts_made": 5,
        "mitigations_discovered": 0,
        "falsification_summary": "Vulnerability survived all 5 adversarial falsification attempts."
      }
    }
  ]
}
```

---

### Phase 4: Deterministic Validation & Compliance Scorecard

#### 1. Validate Findings Against Target Source
Before generating the report, run the deterministic schema and citation validator:
```bash
python .agents/skills/wstg-audit/scripts/validate_findings.py .wstg-audit/verified_findings.json
```
This guarantees zero hallucinated paths, verifies all positive line numbers against real file lengths, and enforces the invariant finding contract.

#### 2. Compile the Compliance Report
```bash
python .agents/skills/wstg-audit/scripts/generate_report.py .wstg-audit/verified_findings.json .wstg-audit/WSTG-REPORT.md
```

#### Scorecard Status Standards (6-State Coverage Ledger)
| Scorecard Status | Meaning & Criteria |
|---|---|
| `🟢 PASS` | **Audited & Defended:** Explicitly audited in scope with 0 confirmed defects (`NO FINDINGS IN TESTED SCOPE`). |
| `🔴 FAIL (X)` | **Confirmed Vulnerabilities:** One or more findings validated with proven `[ENTRYPOINT] -> [SINK]` traces. |
| `🟡 PARTIAL` | **Partially Tested:** Some checks in this domain ran or produced leads, but full domain coverage was not completed. |
| `➖ NOT_APPLICABLE` | **Out of Architecture Scope:** Marked `NOT_APPLICABLE` by `discover.py` (e.g., `WSTG-SESS` on a static React library). |
| `⚪ NOT_TESTED` | **Relevant, Not Audited:** Applicable to this repository, but not audited in this run. |
| `⛔ BLOCKED` | **Blocked by Missing Access/Tooling:** Could not complete due to missing credentials, runtime access, or external scanner. |
