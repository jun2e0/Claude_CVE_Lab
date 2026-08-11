# Vulnerability Scan Report — `product-sales-report-for-woocommerce` v2.0.15

- Generated: 2026-08-11 01:21:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1deb30af9d75d7c2b905e53d06cd0882a4710801b8df852928b7c5c5980f6397`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `admin/admin.php:757` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -757 +757 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					delete_option('ninjalytics_report_dates_'.((int) $_GET['preset']));
```

### 🔵 OPTIONS_WRITE — `admin/settings.php:24` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -24 +24 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'ninjalytics_hide_inactive_templates', $hide_inactive_templates );
```

## Cross-verified false positives

### ⚫ XSS — `admin/admin.php:805` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -805 +805 @@
+                           // FIX: esc_html( $_REQUEST['ninjalytics_reporter'] )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo esc_attr( sanitize_text_field(wp_unslash($_REQUEST['ninjalytics_reporter'])) ); ?>">
```

---

```
======================================
Round Summary

Target:          product-sales-report-for-woocommerce
Version:         2.0.15
Finding:         options_write via delete_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      delete_option('ninjalytics_report_dates_'.((int) $_GET['preset']));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
