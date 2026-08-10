# Vulnerability Scan Report — `themeinwp-import-companion` v1.0.8

- Generated: 2026-08-10 04:19:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1abf692067afbcb1320c8017e034babb0b3df8341a27ed974eea04bdd8d23e7d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `themeinwp-import-companion.php:257` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in TWPIC_ignore_notice (reach=ADMIN) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `themeinwp-import-companion.php:246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themeinwp-import-companion.php
+++ b/themeinwp-import-companion.php
@@ -246 +246 @@
+                       // FIX: esc_html( $TWPIC_new_URI )   /* or esc_attr / wp_kses_post depending on context */
                        href="<?php echo esc_url($TWPIC_new_URI); ?>"><?php _e('I already did', 'themeinwp-import-companion'); ?></a>
```

### ⚫ XSS — `themeinwp-import-companion.php:247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themeinwp-import-companion.php
+++ b/themeinwp-import-companion.php
@@ -247 +247 @@
+                    // FIX: esc_html( $TWPIC_new_URI )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="button button-secondary" href="<?php echo esc_url($TWPIC_new_URI); ?>"><?php _e('Please don\'t show this again', 'themeinwp-import-companion'); ?></a>
```

---

```
======================================
Round Summary

Target:          themeinwp-import-companion
Version:         1.0.8
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
