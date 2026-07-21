# Vulnerability Scan Report — `easy-qr-code-generator` v0.0.2

- Generated: 2026-07-18 01:57:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `37903bff9b168c6b933443698366852c108cb7ce19197d59392cab724c217e55`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ XSS — `easy-qr-code-generator.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-qr-code-generator.php
+++ b/easy-qr-code-generator.php
@@ -248 +248 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="<?php echo admin_url('admin.php?page=' . $this->plugin_slug . '-plugin-page'); ?>" class="nav-tab <?php echo $main_tab ? 'nav-tab-active' : ''; ?>"><?php esc_html_e('Overview'); ?></a>
```

### ⚫ XSS — `easy-qr-code-generator.php:249` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-qr-code-generator.php
+++ b/easy-qr-code-generator.php
@@ -249 +249 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="<?php echo esc_url(add_query_arg(array('tab' => 'shortcode'), admin_url('admin.php?page=' . $this->plugin_slug . '-plugin-page'))); ?>" class="nav-tab <?php echo $shortcode_tab ? 'nav-tab-active' : ''; ?>"><?php esc_html_e('Shortcode'); ?></a>
```

### ⚫ XSS — `easy-qr-code-generator.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-qr-code-generator.php
+++ b/easy-qr-code-generator.php
@@ -250 +250 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="<?php echo esc_url(add_query_arg(array('tab' => 'contact'), admin_url('admin.php?page=' . $this->plugin_slug . '-plugin-page'))); ?>" class="nav-tab <?php echo $contact_tab ? 'nav-tab-active' : ''; ?>"><?php esc_html_e('Contact'); ?></a>
```

---

```
======================================
Round Summary

Target:          easy-qr-code-generator
Version:         0.0.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
