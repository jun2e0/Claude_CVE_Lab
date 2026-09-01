# Vulnerability Scan Report — `custom-related-posts` v1.8.2

- Generated: 2026-09-01 06:51:41Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ff80d69d17d5ad3b92a007fdeeb96508e2c0a0322ce6e8f7bfcb6927d176b404`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 4 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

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

### 🔵 XXE — `addons/import-xml/import-xml.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `simplexml_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches simplexml_load, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/addons/import-xml/import-xml.php
+++ b/addons/import-xml/import-xml.php
@@ -38 +38 @@
+        // FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
         $relations = simplexml_load_file( $_FILES['xml']['tmp_name'] );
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

### 🔶 BROKEN_ACCESS_CONTROL — `helpers/giveaway.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler hide_notice is [ANY-LOGGED-IN? | HIGH] with guard=bv_hide_notice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          custom-related-posts
Version:         1.8.2
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      <?php include( CustomRelatedPosts::get()->coreDir . '/static/faq/'.$sub.'.php' )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
