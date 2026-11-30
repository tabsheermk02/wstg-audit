# WSTG-Audit Skill — Future Enhancements & Integration Roadmap

## 1. Optional Language & Framework Extensibility
- [ ] **Frontend DOM XSS Scanner:**
  - Add AST/regex visitors for React (`dangerouslySetInnerHTML`, `eval()`), Vue (`v-html`), and raw DOM manipulation (`innerHTML`, `outerHTML`).
  - Flag unescaped caller variables injected into DOM sinks.
- [ ] **Rust Backend Surface Mapper:**
  - Add route detection for `actix-web` (`#[get("/...")]`), `axum` (`Router::new().route("/...", get(...))`), and `rocket`.
- [ ] **PHP / Laravel Surface Mapper:**
  - Add route detection for Laravel `Route::get(...)`, `Route::post(...)`, and Symfony controller attributes (`#[Route("/...")]`).

## 2. Dynamic Verification & Tool Bridges
- [ ] **Automated Postman / OpenAPI Bridge:**
  - Export `surface_map.json` directly into an executable Postman Collection (`collection.json`) or OpenAPI 3.1 schema.
  - Auto-generate test assertion scripts checking for 401/403 status codes on unauthenticated routes.
- [ ] **OWASP ZAP / Burp Suite Target Seed Generator:**
  - Export discovered endpoints, gateway routes, and parameter names to a Burp Suite sitemap seed file or ZAP Context file.
  - Eliminates blind spidering by pre-seeding the DAST scanner with 100% of internal and external routes.

## 3. Package & Distribution
- [ ] **Publish Standalone Repository to GitHub (`wstg-audit-skill`).**
- [ ] **Register with `npx skills` and internal agent registries.**
- [ ] **Add pre-commit hook template (`.pre-commit-config.yaml`) for automated local developer checks.**
