# Vulnerability Scan Report — `fluent-smtp` v2.3.1

- Generated: 2026-09-03 22:54:15Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d1c769683346c9a60bad559bda4d372c69d0d33e9911c990d5916a1be62ec636`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 AUTH_BYPASS — `app/Hooks/Handlers/AdminMenuHandler.php:41` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches loose_secret_compare, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Hooks/Handlers/AdminMenuHandler.php
+++ b/app/Hooks/Handlers/AdminMenuHandler.php
@@ -41 +41 @@
+                    // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
                     if ($token && $token == Arr::get($settings, 'slack.token')) {
```

---

```
======================================
Round Summary

Target:          fluent-smtp
Version:         2.3.1
Finding:         auth_bypass via loose_secret_compare
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if ($token && $token == Arr::get($settings, 'slack.token')) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
