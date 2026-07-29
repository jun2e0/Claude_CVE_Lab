# Vulnerability Scan Report — `woo-swish-e-commerce` v3.7.8

- Generated: 2026-07-29 02:24:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6a8a3445457fa8015aed8db6ca0d2fe398f2e5c7637664ce42a3cda374bf50e8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woo-swish-payment-gateway.php:167` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:connect_swish_service`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_connect_swish_service() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woo-swish-payment-gateway.php:168` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:disconnect_swish_service`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_disconnect_swish_service() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `classes/woo-swish-payment-gateway.php:1999` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/woo-swish-payment-gateway.php
+++ b/classes/woo-swish-payment-gateway.php
@@ -1999 +1999 @@
+        // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
         $request_body = file_get_contents("php://input");
```

### ⚫ LFI — `classes/woo-swish-payment-gateway.php:2272` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/woo-swish-payment-gateway.php
+++ b/classes/woo-swish-payment-gateway.php
@@ -2272 +2272 @@
+        // FIX: use an allowlist; validate_file($raw_request_body) and restrict to a known base dir
         $raw_request_body = file_get_contents("php://input");
```

---

```
======================================
Round Summary

Target:          woo-swish-e-commerce
Version:         3.7.8
Finding:         broken_access_control via authed-ajax:connect_swish_service
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_connect_swish_service -> ajax_connect_swish_service()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
