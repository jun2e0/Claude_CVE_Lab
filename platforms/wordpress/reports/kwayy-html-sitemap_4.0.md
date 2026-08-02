# Vulnerability Scan Report — `kwayy-html-sitemap` v4.0

- Generated: 2026-08-02 04:40:27Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `03f714e3f13e3b9cb53d41f5d70875db4228521d03fb97dcee5b068327b6e332`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `kwayy-html-sitemap.php:120` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/kwayy-html-sitemap.php
+++ b/kwayy-html-sitemap.php
@@ -120 +120 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'kwayyhs_sortorder' , sanitize_text_field($_POST['kwayyhs-sortorder']) );
```

### 🟠 OPTIONS_WRITE — `kwayy-html-sitemap.php:135` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/kwayy-html-sitemap.php
+++ b/kwayy-html-sitemap.php
@@ -135 +135 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('kwayyhs_newname_'.$post_type->name, sanitize_text_field( $_POST['kwayyhs_newname_'.$post_type->name] ) );
```

### 🟢 XSS — `kwayy-html-sitemap.php:217` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/kwayy-html-sitemap.php
+++ b/kwayy-html-sitemap.php
@@ -217 +217 @@
+// FIX: esc_html( $kwayyhs_sortorder )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="kwayyhs-sortorder" id="kwayyhs-sortorder" value="<?php echo $kwayyhs_sortorder; ?>" />
```

---

```
======================================
Round Summary

Target:          kwayy-html-sitemap
Version:         4.0
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option( 'kwayyhs_sortorder' , sanitize_text_field($_POST['kwayyhs-sortord
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
