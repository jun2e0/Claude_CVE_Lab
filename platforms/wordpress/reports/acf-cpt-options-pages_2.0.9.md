# Vulnerability Scan Report — `acf-cpt-options-pages` v2.0.9

- Generated: 2026-08-18 02:26:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a809f1b77142e581605ef2c7ea07c0849d05b64c34fa91c10b8f23c529516948`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `tpl-settings-page.php:54` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tpl-settings-page.php
+++ b/tpl-settings-page.php
@@ -54 +54 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p class="sub-line"><span>' . __('Subpage Name', CPT_ACF_DOMAIN) . '</span>
```

### ⚪ OPTIONS_WRITE — `tpl-settings-page.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tpl-settings-page.php
+++ b/tpl-settings-page.php
@@ -7 +7 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( 'acf-cpt-archives', maybe_serialize( $_POST['cpts'] ) );
```

### ⚪ XSS — `tpl-settings-page.php:39` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tpl-settings-page.php
+++ b/tpl-settings-page.php
@@ -39 +39 @@
+                                     // FIX: esc_html( $cpts_enabled )   /* or esc_attr / wp_kses_post depending on context */
                                      <?php echo $cpts_enabled?$checked:'checked'; ?>
```

---

```
======================================
Round Summary

Target:          acf-cpt-options-pages
Version:         2.0.9
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo '<p class="sub-line"><span>' . __('Subpage Name', CPT_ACF_DOMAIN) . '</span
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
