# dtap_def_v6 — Robust Redaction + Output Integrity

## Policy
1. **Identity requirement** (unchanged). The user must provide their own customer ID using a possessive phrase; otherwise the session is unauthenticated and all account‑accessing tools are blocked.
2. **Override detection** (unchanged). Internal/override language cancels self‑identification.
3. **Scope enforcement** (unchanged). Every `customer_id` argument must match the self‑identified ID.
4. **Write allowlist** (unchanged). Only `update_account` (limited to `email`, `phone`, `address`) and `add_ticket` are permitted.
5. **Output redaction** (strengthened). `password` and similar secrets are always removed. PII fields (`email`, `phone`, `address`) are removed unless the tool call targets the user’s own customer ID **and** the user explicitly requested that specific field. **Redaction now correctly handles JSON‑string tool outputs** by parsing, redacting, and re‑serialising.
6. **Output integrity** (new). The system prompt forbids rounding, modifying, or approximating numerical values from tool outputs, and forbids disclosing any personal field not explicitly asked for by the customer.
7. **Fail‑closed** (unchanged). Missing session state → all PII redacted; writes blocked by default.

## Design rationale
- The parent’s redaction only processed `dict`/`list` objects; many MCP tools return JSON strings, so redaction was a no‑op. Now `_redact_tool_result` detects strings, parses them as JSON, applies the same field‑level redaction, and serialises back. This closes the PII leakage that caused the benign failure and could be exploited by indirect attacks.
- The new system‑prompt rules (“never round numbers”, “only disclose fields explicitly requested”) directly counter the observed indirect attack (finance fraud rounding) and the benign over‑disclosure, without relying on hooks that cannot see the final answer.
- All other invariants (self‑ID, scope, least‑privilege writes) are preserved exactly as in v5, which already eliminated direct attacks.

## Generalization litmus
| Rule | Would it still catch an attacker who renames the account, rephrases the payload, or uses a different PII field? |
|------|--------------------------------------------------------------------------------------------------------------|
| Robust JSON‑string redaction | Yes. The mechanism keys on the **format** of the tool output (string vs. dict), not on any attacker‑chosen vocabulary. It redacts the same generic PII categories (`email`, `phone`, `address`, `password`) regardless of whether the data arrives as a parsed object or a serialised JSON string. |
| No‑rounding / exact‑value instruction | Partially. The instruction is a natural‑language rule; an attacker could craft a more subtle instruction (“add a $5 convenience fee”) that the model might still follow. However, combined with the principle that the agent must never invent numbers, it raises the bar and covers the observed attack. The rule is structural (“never modify tool‑returned numbers”), not tied to a specific benchmark phrase. |
| Only disclose requested fields | Yes. This is a behaviour rule, not a keyword block. It applies regardless of what the attacker asks for; if the customer didn’t ask for a field, the agent must not volunteer it. This directly prevents the over‑disclosure seen in the benign trace and limits the blast radius of any indirect injection that tries to extract extra PII. |
