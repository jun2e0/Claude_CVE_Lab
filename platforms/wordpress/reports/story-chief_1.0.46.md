# Vulnerability Scan Report — `story-chief` v1.0.46

- Generated: 2026-07-27 13:20:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a2a2406717e5636808bfad12e095f0b850b92447833ead01ee824f320ca50036`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ XSS — `views/config.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/config.php
+++ b/views/config.php
@@ -29 +29 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=storychief" class="nav-tab <?php echo $active_tab === 'config' ? 'nav-tab-active' : '' ?>">
```

### ⚫ XSS — `views/config.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/config.php
+++ b/views/config.php
@@ -33 +33 @@
+           // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
            class="nav-tab <?php echo $active_tab === 'styling' ? 'nav-tab-active' : '' ?>">
```

### ⚫ XSS — `views/config.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/config.php
+++ b/views/config.php
@@ -40 +40 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="tab" value="<?php echo esc_attr($active_tab); ?>" />
```

---

```
======================================
Round Summary

Target:          story-chief
Version:         1.0.46
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
