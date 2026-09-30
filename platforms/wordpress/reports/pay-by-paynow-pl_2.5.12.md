# Vulnerability Scan Report — `pay-by-paynow-pl` v2.5.12

- Generated: 2026-09-30 23:04:59Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6eed48a59b5772ad0d4c604fd41de3b43f8786ff808d515707f6610c2f1fb595`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-gateway-pay-by-paynow-pl-notification-handler.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_gateway_pay_by_paynow_pl`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler handle_notification() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-gateway-pay-by-paynow-pl-notification-handler.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-pay-by-paynow-pl-notification-handler.php
+++ b/includes/class-wc-gateway-pay-by-paynow-pl-notification-handler.php
@@ -35 +35 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = trim( file_get_contents( 'php://input' ) );
```

---

```
======================================
Round Summary

Target:          pay-by-paynow-pl
Version:         2.5.12
Finding:         broken_access_control via unauth-wc-api:wc_gateway_pay_by_paynow_pl
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wc_gateway_pay_by_paynow_pl -> handle_notification()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
