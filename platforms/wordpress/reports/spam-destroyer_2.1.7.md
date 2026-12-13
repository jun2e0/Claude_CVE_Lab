# Vulnerability Scan Report — `spam-destroyer` v2.1.7

- Generated: 2026-12-13 10:18:34Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `99ad402fc4ef18f176e3561a1d8c7706d80f34177c8c9a3362af4d93096c7e93`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/class-spam-destroyer-generate-captcha.php:98` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-spam-destroyer-generate-captcha.php
+++ b/inc/class-spam-destroyer-generate-captcha.php
@@ -98 +98 @@
+// FIX: esc_html( $image_blob )   /* or esc_attr / wp_kses_post depending on context */
 echo $image_blob;
```

---

```
======================================
Round Summary

Target:          spam-destroyer
Version:         2.1.7
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $image_blob;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
