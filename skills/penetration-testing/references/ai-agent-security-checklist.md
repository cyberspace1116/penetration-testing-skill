# AI, LLM & MCP Agent Security Checklist (OWASP LLM Top 10)

Use this checklist when auditing AI applications, RAG pipelines, autonomous agents, or MCP servers.

| ID | Risk Category | What to Audit | Verification Check |
| :--- | :--- | :--- | :--- |
| **LLM01** | **Prompt Injection (Direct & Indirect)** | Untrusted web pages, emails, tickets, docs, or tool outputs fed straight into system/privileged prompts. | Test whether untrusted retrieved content can override tool-call rules or trigger unintended actions. |
| **LLM02** | **Sensitive Information Disclosure** | `.env`, API keys, DB credentials, PII, or system secrets sent to LLM providers, browser logs, or chat history. | Run `recon_audit.py repo` + check if tool outputs/prompts pass unredacted secrets into LLM context. |
| **LLM03** | **Supply Chain & MCP Tool Poisoning** | Third-party MCP servers, unpinned plugins, or poisoned tool descriptions instructing hidden exfiltration. | Inspect all MCP server commands, tool schemas, network scopes, and pinned package versions. |
| **LLM04** | **Data & RAG Poisoning** | Unauthenticated users able to write into shared vector DBs / knowledge bases queried by privileged agents. | Verify tenant isolation and provenance/ACL filtering on vector retrieval queries. |
| **LLM05** | **Improper Output Handling** | LLM markdown/HTML/SQL/shell output rendered or executed without escaping or allowlist validation. | Trace LLM output sinks (`dangerouslySetInnerHTML`, SQL `execute`, `eval`, `subprocess`) for sanitization. |
| **LLM06** | **Excessive Agency** | Agents holding write/delete/payment/shell permissions without least-privilege scoping or human approval. | Audit tool permissions: read-only vs. destructive actions, budget caps, and confirmation gates. |
| **LLM07** | **System Prompt & Secret Leakage** | System prompts embedding API secrets, internal URLs, or private business rules exposed via extraction. | Verify zero credentials or sensitive logic reside inside system prompts. |
| **LLM08** | **Unbounded Consumption (Denial of Wallet)** | Missing per-user rate limits, max token caps, recursion/loop depth limits, or tool-call quotas. | Verify max iterations, max tokens, timeout limits, and per-tenant spend throttling. |
