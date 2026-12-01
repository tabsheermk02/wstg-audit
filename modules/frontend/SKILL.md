# Module: Frontend & Client-Side Security (`FRONTEND-DOM` / `WSTG-CLNT`)

Load this module when `repo_profile.json` marks `FRONTEND-DOM` or `WSTG-CLNT` as `APPLICABLE`.

## Priority Checks
1. **DOM XSS Sinks:** Inspect `dangerouslySetInnerHTML` (React), `v-html` (Vue), `innerHTML` / `outerHTML` / `document.write` (vanilla JS/TS), and `eval()` / `new Function()`. Confirm whether user-controlled props, URL params (`location.search`), or API responses reach these sinks without DOMPurify/sanitization.
2. **Cross-Origin Messaging:** Check `window.addEventListener("message", ...)` handlers for missing `event.origin` allowlist checks.
3. **Client-Side Secret Exposure:** Ensure `NEXT_PUBLIC_*`, `VITE_*`, or `REACT_APP_*` env vars do not embed private API keys, admin tokens, or database credentials.
4. **Open Redirects & Token Storage:** Check client-side redirect targets (`router.push(nextUrl)`, `window.location = ...`) and `localStorage` storage of sensitive refresh tokens.
