# Vulnerability Scan Report — `recaptcha-in-wp-comments-form` v9.1.2

- Generated: 2026-08-07 09:53:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `94cc060837a9babbb3434f8ac89594844a83729de47c73de0c688eb250154901`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `recaptcha/examples/example-captcha.php:103` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/recaptcha/examples/example-captcha.php
+++ b/recaptcha/examples/example-captcha.php
@@ -103 +103 @@
+// FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
 echo '<tt>' , $code , '</tt> ';
```

---

```
======================================
Round Summary

Target:          recaptcha-in-wp-comments-form
Version:         9.1.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<tt>' , $code , '</tt> ';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
