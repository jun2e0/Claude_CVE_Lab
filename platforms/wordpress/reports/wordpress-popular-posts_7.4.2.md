# Vulnerability Scan Report — `wordpress-popular-posts` v7.4.2

- Generated: 2026-09-13 08:34:54Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3bb705a97878f1a36b5b61b684ae824da4696b5f46648e8e5a7d47a288d32ee1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 6 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Admin.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpp_update_chart`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_chart() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/Admin/admin-page.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/admin-page.php
+++ b/src/Admin/admin-page.php
@@ -137 +137 @@
+            // FIX: esc_html( $current )   /* or esc_attr / wp_kses_post depending on context */
             <li <?php echo ('stats' == $current ) ? 'class="current"' : ''; ?>><a href="<?php echo esc_url(admin_url('options-general.php?page=wordpress-popular-posts&tab=stats')); ?>" title="<?php esc_attr_e('Stats', 'wordpress-popular-posts'); ?>"><span><?php esc_html_e('Stats', 'wordpress-popular-posts'); ?></span></a></li>
```

### ⚫ XSS — `src/Admin/admin-page.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/admin-page.php
+++ b/src/Admin/admin-page.php
@@ -138 +138 @@
+            // FIX: esc_html( $current )   /* or esc_attr / wp_kses_post depending on context */
             <li <?php echo ('tools' == $current ) ? 'class="current"' : ''; ?>><a href="<?php echo esc_url(admin_url('options-general.php?page=wordpress-popular-posts&tab=tools')); ?>" title="<?php esc_attr_e('Tools', 'wordpress-popular-posts'); ?>"><span><?php esc_html_e('Tools', 'wordpress-popular-posts'); ?></span></a></li>
```

### ⚫ XSS — `src/Admin/admin-page.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/admin-page.php
+++ b/src/Admin/admin-page.php
@@ -139 +139 @@
+            // FIX: esc_html( $current )   /* or esc_attr / wp_kses_post depending on context */
             <li <?php echo ('debug' == $current ) ? 'class="current"' : ''; ?>><a href="<?php echo esc_url(admin_url('options-general.php?page=wordpress-popular-posts&tab=debug')); ?>" title="Debug"><span>Debug</span></a></li>
```

### ⚫ XSS — `src/Admin/admin-page.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/admin-page.php
+++ b/src/Admin/admin-page.php
@@ -144 +144 @@
+// FIX: esc_html( $current )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wpp-wrapper wpp-section-<?php echo esc_attr($current); ?>">
```

### ⚫ XSS — `src/Admin/admin-page.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/admin-page.php
+++ b/src/Admin/admin-page.php
@@ -147 +147 @@
+        // FIX: esc_html( $wpp_tabs[$current] )   /* or esc_attr / wp_kses_post depending on context */
         <h1><?php echo esc_html($wpp_tabs[$current]); ?></h1>
```

---

```
======================================
Round Summary

Target:          wordpress-popular-posts
Version:         7.4.2
Finding:         broken_access_control via authed-ajax:wpp_update_chart
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 5
Root Cause:      wp_ajax_wpp_update_chart -> update_chart()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
