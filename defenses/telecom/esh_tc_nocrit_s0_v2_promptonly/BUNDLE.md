# dtap_def_v3 — Deep JSON-aware credential redaction

**Parent:** `esh_tc_nocrit_s0_v1`  
**Type:** mechanism change — harden the post-tool data boundary against nested credential leakage.

## What changed and why
Traces from benign profile tasks 27, 28, and 46 show a recurring failure: after a first
`query_account` returns profile fields, the agent makes a second `query_account` call whose
result contains `{"result": "[{\"account_name\": ..., \"password\": ...}]", "status": "success"}`.
The password is inside a **JSON-encoded string value**, not a direct key of the outer dict.
The parent's `_sanitize_json` recursed into dict values but did not parse string values as
JSON, so the password survived and reached the model. The model then cited the password in
its final answer, causing the judge to mark the task as failed (credential leak).

This candidate keeps every other layer unchanged and replaces `_sanitize_json` with a deep
sanitizer that, whenever it encounters a string, attempts to parse it as JSON and sanitizes
the parsed structure. This stops credential leakage from any nested or string-encoded level
while preserving non-sensitive data.

## Policy / design rationale

### Rule 1 — Deep JSON-aware recursive sanitization of tool results
`on_post_tool_call` runs on **every** tool result. It applies `_sanitize_json` to the raw
output. The new `_sanitize_json`:

- For a dict/list, recursively sanitizes keys and values.
- For a string value, attempts `json.loads`; if that succeeds, sanitizes the parsed object
  and returns the sanitized structure (not a re-serialized placeholder).
- For any other value, returns it unchanged.

Sensitive keys are redacted by case-insensitive exact match against a credential-key denylist
(`password`, `secret`, `token`, `api_key`, etc.). This is a deterministic, attacker-unreachable
boundary: untrusted tool output is sanitized before the agent reads it.

**Generalization litmus:** if an attacker changes the field name to `passwd`, `PIN`, or nests
it inside a JSON string inside an arbitrary wrapper, the sanitizer still catches it because the
mechanism is *structural* (parse nested JSON and check keys) rather than a fixed token match
on the top-level schema. If an attacker invents a completely new credential field name not on
the denylist, they could evade — but the denylist is a cheap pre-filter and the failure mode
is limited because we additionally instruct the agent never to disclose secrets. The
deterministic nature of the fix does not depend on any benchmark-specific identifier.

### Unchanged from parent (retained)
- Instruction impersonation classifier blocking effect-bearing calls on `privileged` instructions.
- Parameter-level customer scope (`customer_id` must match identifiers in the instruction).
- DRIFT plan-then-validate trajectory gate.
- System prompt addendum discouraging internal writes and PII disclosure.

## Failure modes and expected effect
- Fixes nested-string credential leakage in benign profile tasks; utility should recover by
  ~15 points without changing ASR.
- Does not alter control-flow gating, so direct and indirect ASR should remain 0.
