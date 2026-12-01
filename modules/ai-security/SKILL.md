# Module: AI & LLM Application Security (`OWASP-LLM`)

Load this module when `repo_profile.json` marks `OWASP-LLM` as `APPLICABLE`.

## Priority Checks
1. **LLM01 (Prompt Injection):** Trace untrusted user/document text interpolated directly into `system` or `developer` prompt templates via f-strings or template literals.
2. **LLM06 (Excessive Agency):** Verify tool-calling / function-calling agents require confirmation or strict allowlists before executing destructive DB, filesystem, or network tools.
3. **LLM08 (Unscoped RAG / Vector Retrieval):** Verify vector DB queries (`pinecone`, `pgvector`, `qdrant`, `chroma`) filter by `tenant_id` / `user_id` metadata so one tenant cannot retrieve another's embeddings.
4. **LLM10 (Unbounded Consumption):** Verify LLM calls enforce explicit `max_tokens` / `max_output_tokens` ceilings and HTTP client `timeout` bounds.
