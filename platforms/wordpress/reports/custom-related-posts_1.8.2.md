# Vulnerability Scan Report — `custom-related-posts` v1.8.2

- Generated: 2026-07-27 02:02:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cee5305be8b531ffc38b795d6006c9cbdc5a014b3c7a0235c4e4cfe1ddb5efdb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### 🟠 LFI — `static/faq.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/static/faq.php
+++ b/static/faq.php
@@ -43 +43 @@
+    // FIX: use an allowlist; validate_file($sub) and restrict to a known base dir
     <?php include( CustomRelatedPosts::get()->coreDir . '/static/faq/'.$sub.'.php' ); ?>
```

### ⚪ XSS — `static/faq.php:32` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/static/faq.php
+++ b/static/faq.php
@@ -32 +32 @@
+        // FIX: esc_html( $sub )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo admin_url('edit.php?post_type=' . CRP_POST_TYPE . '&page=crp_faq&sub=getting_started'); ?>" class="nav-tab<?php if( $sub == 'getting_started' ) echo ' nav-tab-active'; ?>">
```

### ⚪ XSS — `static/faq.php:34` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/static/faq.php
+++ b/static/faq.php
@@ -34 +34 @@
+        // FIX: esc_html( $sub )   /* or esc_attr / wp_kses_post depending on context */
         </a><a href="<?php echo admin_url('edit.php?post_type=' . CRP_POST_TYPE . '&page=crp_faq&sub=whats_new'); ?>" class="nav-tab<?php if( $sub == 'whats_new' ) echo ' nav-tab-active'; ?>">
```

### ⚪ XSS — `static/faq.php:36` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/static/faq.php
+++ b/static/faq.php
@@ -36 +36 @@
+        // FIX: esc_html( $sub )   /* or esc_attr / wp_kses_post depending on context */
         </a><a href="<?php echo admin_url('edit.php?post_type=' . CRP_POST_TYPE . '&page=crp_faq&sub=support'); ?>" class="nav-tab<?php if( $sub == 'support' ) echo ' nav-tab-active'; ?>">
```

### ⚪ XSS — `static/faq.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/static/faq.php
+++ b/static/faq.php
@@ -38 +38 @@
+        // FIX: esc_html( $sub )   /* or esc_attr / wp_kses_post depending on context */
         </a><a href="<?php echo admin_url('edit.php?post_type=' . CRP_POST_TYPE . '&page=crp_faq&sub=our_plugins'); ?>" class="nav-tab<?php if( $sub == 'our_plugins' ) echo ' nav-tab-active'; ?>">
```

---

```
======================================
Round Summary

Target:          custom-related-posts
Version:         1.8.2
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      <?php include( CustomRelatedPosts::get()->coreDir . '/static/faq/'.$sub.'.php' )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
