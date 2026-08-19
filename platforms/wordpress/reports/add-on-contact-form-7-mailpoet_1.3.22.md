# Vulnerability Scan Report — `add-on-contact-form-7-mailpoet` v1.3.22

- Generated: 2026-08-19 01:50:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e97573250caa65f87e4fd1956359ab4aa848a1f0feb3832f8ebffc060960640c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `includes/class-mailpoet-cf7-integration.php:167` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mailpoet-cf7-integration.php
+++ b/includes/class-mailpoet-cf7-integration.php
@@ -167 +167 @@
-									<?php echo $attributes; ?> value="<?php echo $value; ?>" data-key="<?php echo $key; ?>" 
+									// FIX: esc_html( $attributes )   /* or esc_attr / wp_kses_post depending on context */
+									<?php echo $attributes; ?> value="<?php echo $value; ?>" data-key="<?php echo $key; ?>"
```

### ⚪ XSS — `includes/class-mailpoet-cf7-integration.php:174` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mailpoet-cf7-integration.php
+++ b/includes/class-mailpoet-cf7-integration.php
@@ -174 +174 @@
+										// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 										> <span class="wpcf7-list-value"><?php echo $value; ?></span><br/>
```

---

```
======================================
Round Summary

Target:          add-on-contact-form-7-mailpoet
Version:         1.3.22
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <?php echo $attributes; ?> value="<?php echo $value; ?>" data-key="<?php echo $k
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
