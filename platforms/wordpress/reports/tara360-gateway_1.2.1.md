# Vulnerability Scan Report — `tara360-gateway` v1.2.1

- Generated: 2026-09-16 04:16:53Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d189e9894a75ee3c7a5e4c0f22795c08683f2a026d00f212b5438f7309d7c812`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🧭 sweep_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `includes/class-wc-gateway-tara360.php:470` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-tara360.php
+++ b/includes/class-wc-gateway-tara360.php
@@ -470 +470 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $history )   /* never interpolate raw */
 $history = $trace_token !== '' ? $wpdb->get_row(
```

### 🟣 BROKEN_ACCESS_CONTROL — `tara360-gateway.php:108` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_gateway_tara360`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler t360g_handle_payment_callback() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `tara360-gateway.php:113` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `woocommerce_api_wc_gateway_tara360 -> t360g_handle_payment_callback`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point woocommerce_api_wc_gateway_tara360 reaches t360g_handle_payment_callback() with NO authorization guard, and that path touches tara360_checkout_return_handler() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-gateway-tara360.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-tara360.php
+++ b/includes/class-wc-gateway-tara360.php
@@ -256 +256 @@
+            // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
             $body = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          tara360-gateway
Version:         1.2.1
Finding:         sqli via wpdb->get_row
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      $history = $trace_token !== '' ? $wpdb->get_row(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
