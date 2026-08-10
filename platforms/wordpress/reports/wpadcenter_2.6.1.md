# Vulnerability Scan Report — `wpadcenter` v2.6.1

- Generated: 2026-08-10 10:26:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0dc05c1333ee12bf43133581c74cc50d3f47c02451c424628d182e9e9cfa07ec`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/class-wpadcenter-admin.php:2854` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpadcenter-admin.php
+++ b/admin/class-wpadcenter-admin.php
@@ -2854 +2854 @@
+// FIX: esc_html( $csv_string )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_kses_data( $csv_string );
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/wpadcenter-admin-display.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wpadcenter-admin-display.php
+++ b/admin/partials/wpadcenter-admin-display.php
@@ -27 +27 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ); }
```

---

```
======================================
Round Summary

Target:          wpadcenter
Version:         2.6.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      echo wp_kses_data( $csv_string );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
