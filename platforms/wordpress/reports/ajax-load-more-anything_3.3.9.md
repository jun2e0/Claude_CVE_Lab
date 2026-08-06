# Vulnerability Scan Report — `ajax-load-more-anything` v3.3.9

- Generated: 2026-08-06 00:27:11Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `29a19136e910ae3b9d72e3b242a41f3430f942688538d5ca2cf212a388516898`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `inc/ald-functions.php:99` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/ald-functions.php
+++ b/inc/ald-functions.php
@@ -99 +99 @@
+// FIX: esc_html( $general_hide_selectors )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo implode(',', $general_hide_selectors); // phpcs:ignore ?>{
```

### 🟢 XSS — `inc/ald-functions.php:112` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/ald-functions.php
+++ b/inc/ald-functions.php
@@ -112 +112 @@
+// FIX: esc_html( $custom_css )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo  $custom_css; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
```

### 🔵 OPTIONS_WRITE — `admin/functions.php:164` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/functions.php
+++ b/admin/functions.php
@@ -164 +164 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option('ald_options', $options);
```

---

```
======================================
Round Summary

Target:          ajax-load-more-anything
Version:         3.3.9
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <?php echo implode(',', $general_hide_selectors); // phpcs:ignore ?>{
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
