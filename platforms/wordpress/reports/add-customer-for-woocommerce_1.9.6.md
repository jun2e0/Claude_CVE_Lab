# Vulnerability Scan Report — `add-customer-for-woocommerce` v1.9.6

- Generated: 2026-07-29 03:58:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `083bfb4e1e9d85008e8c01d41b5d071bb0ccab5290fd17ad2c4325591af61ebc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `include/tools/helper.php:580` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/tools/helper.php
+++ b/include/tools/helper.php
@@ -580 +580 @@
+// FIX: esc_html( $notice )   /* or esc_attr / wp_kses_post depending on context */
 echo $notice;
```

### ⚪ XSS — `templates/backend/backend-options-page.php:26` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/backend/backend-options-page.php
+++ b/templates/backend/backend-options-page.php
@@ -26 +26 @@
+    // FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
     <a href="?page=wac_general_options" class="nav-tab <?php if ($current_tab === null) {echo 'nav-tab-active';} ?>"><?php echo __('General', 'wac'); ?></a>
```

### ⚪ XSS — `templates/backend/backend-options-page.php:27` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/backend/backend-options-page.php
+++ b/templates/backend/backend-options-page.php
@@ -27 +27 @@
+    // FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
     <a href="?page=wac_general_options&tab=template" class="nav-tab <?php if ($current_tab === 'template') {echo 'nav-tab-active';} ?>"><?php echo __('Template', 'wac'); ?></a>
```

### ⚪ XSS — `templates/backend/backend-options-page.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/backend/backend-options-page.php
+++ b/templates/backend/backend-options-page.php
@@ -28 +28 @@
+    // FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
     <a href="?page=wac_general_options&tab=support" class="nav-tab <?php if ($current_tab === 'support') {echo 'nav-tab-active';} ?>"><?php echo __('Support', 'wac'); ?></a>
```

---

```
======================================
Round Summary

Target:          add-customer-for-woocommerce
Version:         1.9.6
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo $notice;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
