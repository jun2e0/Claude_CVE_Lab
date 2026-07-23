# Vulnerability Scan Report — `lw-all-in-one` v1.10.3

- Generated: 2026-07-23 13:37:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a90f03942791fce2480726905e07214f4e528e5409973bfd67206f0e625c2d10`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `admin/partials/lw-all-in-one-admin-display.php:488` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/lw-all-in-one-admin-display.php
+++ b/admin/partials/lw-all-in-one-admin-display.php
@@ -488 +488 @@
+                      // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                       <select id="tipo_contratto" name="<?php echo esc_attr($this->plugin_name);?>[lw_cf7_fields][tipo_contratto]" <?php if (isset($_GET['fix_packet']) && $lw_cf7_fields_tipo_contratto == '') echo 'class="focus"' ;?>>
```

### ⚫ XSS — `admin/partials/lw-all-in-one-admin-display.php:501` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/lw-all-in-one-admin-display.php
+++ b/admin/partials/lw-all-in-one-admin-display.php
@@ -501 +501 @@
+                      // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                       <input type="number" id="id_contratto" name="<?php echo esc_attr($this->plugin_name); ?>[lw_cf7_fields][id_contratto]" min="1" max="100000" value="<?php echo ($lw_cf7_fields_id_contratto != '') ? esc_attr($lw_cf7_fields_id_contratto) : '';?>"<?php if (isset($_GET['fix_packet']) && $lw_cf7_fields_id_contratto == '') echo 'class="focus"' ;?>>
```

---

```
======================================
Round Summary

Target:          lw-all-in-one
Version:         1.10.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
