# Module: Web & API Security (OWASP WSTG v4.2)

Load this module when `repo_profile.json` marks `WSTG-ATHN`, `WSTG-ATHZ`, `WSTG-SESS`, `WSTG-IDMT`, `WSTG-APIT`, or `WSTG-BUSL` as `APPLICABLE`.

## Priority Checks
1. **Gateway-to-Service Trust Chain:** Verify perimeter mappings (`container.py`, Nginx, Envoy, K8s Ingress) do not expose unauthenticated mutating or destructive routes.
2. **Broken Object-Level Authorization (BOLA / IDOR — `WSTG-ATHZ-02`):** Inspect both mutating (`POST`/`PUT`/`PATCH`/`DELETE`) and read (`GET`) routes taking `{user_id}`, `{student_id}`, or query IDs. Flag coarse tenant/school checks that skip caller-to-resource ownership or roster mapping.
3. **Authentication & Session (`WSTG-ATHN`, `WSTG-SESS`):** Verify WebSockets do not transport bearer tokens in URL query strings (`?token=`, CWE-598), and verify Redis/cache keys are namespaced and atomic.
4. **Business Logic (`WSTG-BUSL`):** Check state transitions, replay protection, and race conditions on financial/OTP/quota endpoints.
5. **Mandatory Core Auth & Session Files Checklist (Do Not Skip):** Even when `surface_map.json` shows no flags on authenticated routes, always read the repo's **token verifier**, **token refresh use case** (check inactive/deleted account checks & `refresh` vs `access` separation), **CORS/rate-limit middleware**, and **session cache serializer** (check plaintext OAuth secrets in Redis).

Reference deep guides in `references/attack_guides/` when tracing complex protocol or multi-tenant flaws.
