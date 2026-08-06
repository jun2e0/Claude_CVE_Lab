# Vulnerability Scan Report — `products-extractor-for-woocommerce` v2.2.0

- Generated: 2026-08-06 02:31:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `973bee099ba852dc1a7883d890c02eb256b8a2106fb23031c2c55673ab990608`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/Utils/Options.php:72` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $enabled)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Utils/Options.php
+++ b/includes/Utils/Options.php
@@ -72 +72 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option(self::ORDER_STATUS_ENABLED_OPTION, self::normalize_bool($enabled), true);
```

### 🟢 OPTIONS_WRITE — `includes/Utils/Options.php:96` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $enabled)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Utils/Options.php
+++ b/includes/Utils/Options.php
@@ -96 +96 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option(self::ORDERS_LIST_API_ENABLED_OPTION, self::normalize_bool($enabled), true);
```

### ⚪ HEADER_INJECTION — `includes/OrderTrackingHandler.php:126` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/OrderTrackingHandler.php
+++ b/includes/OrderTrackingHandler.php
@@ -126 +126 @@
+            // FIX: strip CR/LF and sanitize before header( $torob_clid )
             setcookie(self::COOKIE_NAME, $torob_clid, [
```

---

```
======================================
Round Summary

Target:          products-extractor-for-woocommerce
Version:         2.2.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      return update_option(self::ORDER_STATUS_ENABLED_OPTION, self::normalize_bool($en
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
