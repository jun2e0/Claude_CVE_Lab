# Vulnerability Scan Report — `admin-menu-tree-page-view` v2.8.10

- Generated: 2026-07-22 10:19:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f3326ba4cfc19fca1449e0c4041e916398597682eb39525e4fe2978fa63db713`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `index.php:456` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -456 +456 @@
+// FIX: esc_html( $editLink )   /* or esc_attr / wp_kses_post depending on context */
 echo $editLink;
```

### 🟡 XSS — `includes/settings.php:87` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -87 +87 @@
+// FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="' . $post_type->name . '" ' . selected( $post_type->name, $selected_post_type, false ) . '>' . $post_type->labels->singular_name . '</option>';
```

### 🟡 XSS — `includes/settings.php:101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -101 +101 @@
+// FIX: esc_html( $selected_post_type )   /* or esc_attr / wp_kses_post depending on context */
 <ul class="admin-menu-tree-page-tree" id="amtpv-container" data-post-type="<?php echo $selected_post_type; ?>">
```

### 🟡 XSS — `includes/settings.php:116` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -116 +116 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo admin_menu_tree_page_view_get_content( $args, $selected_post_type );
```

---

```
======================================
Round Summary

Target:          admin-menu-tree-page-view
Version:         2.8.10
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo $editLink;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
