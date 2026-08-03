# Vulnerability Scan Report — `flash-toolkit` v1.2.6

- Generated: 2026-08-03 04:23:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cb0eb774b8834da8154c912e2f1e33c1419a0d7080485e31b7858977b104bd5b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/class-flash-sidebars.php:38` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $name); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-flash-sidebars.php
+++ b/includes/class-flash-sidebars.php
@@ -38 +38 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'flash_toolkit_custom_sidebars', $sidebars );
```

### 🟢 OPTIONS_WRITE — `includes/class-flash-sidebars.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $name); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-flash-sidebars.php
+++ b/includes/class-flash-sidebars.php
@@ -47 +47 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'flash_toolkit_custom_sidebars', $sidebars );
```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/class-flash-admin-permalink-settings.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-flash-admin-permalink-settings.php
+++ b/includes/admin/class-flash-admin-permalink-settings.php
@@ -102 +102 @@
+					// FIX: esc_html( $portfolio_base )   /* or esc_attr / wp_kses_post depending on context */
 					<td><code class="default-example"><?php echo esc_html( home_url() ); ?>/?portfolio=sample-portfolio</code> <code class="non-default-example"><?php echo esc_html( home_url() ); ?>/<?php echo esc_html( $portfolio_base ); ?>/sample-portfolio/</code></td>
```

---

```
======================================
Round Summary

Target:          flash-toolkit
Version:         1.2.6
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      update_option( 'flash_toolkit_custom_sidebars', $sidebars );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
