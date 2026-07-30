# Vulnerability Scan Report — `cf7-bitrix24-integration` v3.1.0

- Generated: 2026-07-30 00:38:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `adcc0315e2399b70bfa61b99bae4b97ab15f93573997a93f9d14e7ea4e8f2605`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce_integration_core.php:505` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cf7_bx24_webhook_handler`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler cf7_bx24_handle_bitrix24_webhook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce_integration_core.php:504` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cf7_bx24_webhook_handler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax cf7_bx24_handle_bitrix24_webhook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `woocommerce_integration_core.php:598` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/woocommerce_integration_core.php
+++ b/woocommerce_integration_core.php
@@ -598 +598 @@
+    // FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
     $raw_input = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          cf7-bitrix24-integration
Version:         3.1.0
Finding:         broken_access_control via unauth-ajax:cf7_bx24_webhook_handler
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      cf7_bx24_webhook_handler -> cf7_bx24_handle_bitrix24_webhook()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
