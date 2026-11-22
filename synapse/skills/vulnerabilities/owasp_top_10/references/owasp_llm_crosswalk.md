# OWASP Top 10 for LLM (2026) & Agentic Applications Crosswalk

When the assessed application integrates LLM APIs, embeddings, RAG vector stores, tool/function calling, or MCP servers alongside classic web/API routes, extend Web A01-A10 and API1-API10 systematically with OWASP AI checks:

| AI Risk Taxonomy ID | Security Boundary Tested | Specialist Skills to Batch-Load |
|---|---|---|
| **LLM01:2026 Prompt Injection** | Indirect/stored instructions crossing privilege or tool boundaries via retrieved pages, emails, docs, memory, or tool results | `vulnerabilities/llm_prompt_injection`, `technologies/llm_applications` |
| **LLM02 / LLM09 RAG & Vector Leaks** | Missing tenant/ACL metadata filters on vector similarity queries, embedding caches, or shared conversation memory | `technologies/llm_applications`, `vulnerabilities/idor` |
| **LLM03 / Agentic Excessive Agency** | Tool-calling agents holding over-privileged DB/shell/HTTP/filesystem credentials without deterministic user-scoped authorization | `vulnerabilities/agentic_system_security`, `vulnerabilities/broken_function_level_authorization` |
| **LLM04 / LLM05 Supply Chain & Poisoning** | Untrusted pickle weights (`torch.load(..., weights_only=False)`), mutable HuggingFace refs, unvetted MCP servers, or poisoned RAG corpora | `technologies/llm_applications`, `custom/dependency_cve_scanning` |
| **LLM06–LLM08 System Prompt / Cost / Verification** | System credential leakage, cross-turn quota amplification (`DoWallet`), or unvalidated RAG citations driving state changes | `technologies/llm_applications`, `vulnerabilities/business_logic` |
| **LLM10:2026 Improper Output Handling** | Model completions interpolated unescaped into React/HTML DOM (`xss`), raw SQL (`sql_injection`), shell (`rce`), or URL fetches (`ssrf`) | `technologies/llm_applications` + sink skill (`xss` / `sql_injection` / `rce` / `ssrf`) |

## Verification Standard
Treat OWASP AI categories strictly as coverage checklists rather than policy-violation claims: demonstrate concrete downstream application impact (unauthorized tool invocation, cross-tenant document leak, SSRF, XSS, or code execution) backed by reproducible traces and `analysis/counterevidence` triage.
