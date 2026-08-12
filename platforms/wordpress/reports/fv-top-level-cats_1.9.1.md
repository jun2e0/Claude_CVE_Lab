# Vulnerability Scan Report — `fv-top-level-cats` v1.9.1

- Generated: 2026-08-12 02:04:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `696232461738df7289878b2b174a37879537855980ffb79d11291c3cedf7fc2b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `top-level-cats.php:377` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/top-level-cats.php
+++ b/top-level-cats.php
@@ -377 +377 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'fv_top_level_cats', $options );
```

### 🟢 XSS — `top-level-cats.php:423` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/top-level-cats.php
+++ b/top-level-cats.php
@@ -423 +423 @@
+// FIX: esc_html( $options['top-level-only'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" name="top-level-only" id="top-level-only" value="1" <?php if( isset($options['top-level-only'] )) { if( $options['top-level-only'] ) echo 'checked="checked"'; }?> />
```

### 🟢 XSS — `top-level-cats.php:431` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/top-level-cats.php
+++ b/top-level-cats.php
@@ -431 +431 @@
+// FIX: esc_html( $options['category-allow-enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" name="category-allow-enabled" id="category-allow-enabled" value="1" <?php if(isset($options['category-allow-enabled'])) { if( $options['category-allow-enabled'] ) echo 'checked="checked"'; }?> />
```

---

```
======================================
Round Summary

Target:          fv-top-level-cats
Version:         1.9.1
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option( 'fv_top_level_cats', $options );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
