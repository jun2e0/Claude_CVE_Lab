# Vulnerability Scan Report — `yotpo-social-reviews-for-woocommerce` v1.8.2

- Generated: 2026-08-03 01:22:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `85889a2598af877bb848f58d4d93134cc595760ce850de375d4845f0fa8ebe80`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `templates/wc-yotpo-settings.php:207` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/templates/wc-yotpo-settings.php
+++ b/templates/wc-yotpo-settings.php
@@ -207 +207 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('yotpo_settings', $new_settings)
```

### 🟢 OPTIONS_WRITE — `templates/wc-yotpo-settings.php:254` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/templates/wc-yotpo-settings.php
+++ b/templates/wc-yotpo-settings.php
@@ -254 +254 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('yotpo_settings', $current_settings);
```

### 🟢 OPTIONS_WRITE — `wc_yotpo.php:482` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wc_yotpo.php
+++ b/wc_yotpo.php
@@ -482 +482 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('yotpo_settings', $yotpo_settings);
```

### 🟢 XSS — `wc_yotpo.php:564` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $msg/$name); second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/wc_yotpo.php
+++ b/wc_yotpo.php
@@ -564 +564 @@
+// FIX: esc_html( $msg )   /* or esc_attr / wp_kses_post depending on context */
 $msg = print_r( $msg, true );
```

---

```
======================================
Round Summary

Target:          yotpo-social-reviews-for-woocommerce
Version:         1.8.2
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      update_option('yotpo_settings', $new_settings)
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
