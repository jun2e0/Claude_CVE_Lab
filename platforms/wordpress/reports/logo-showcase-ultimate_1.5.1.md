# Vulnerability Scan Report — `logo-showcase-ultimate` v1.5.1

- Generated: 2026-07-27 12:06:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `367cf9633b0805022eef46dc051ecb7552adc4b8a3586ee15bd73c88dfd20e2f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `classes/appsero/src/License.php:719` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/appsero/src/License.php
+++ b/classes/appsero/src/License.php
@@ -719 +719 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'appsero_client_license_form_action', $url );
```

---

```
======================================
Round Summary

Target:          logo-showcase-ultimate
Version:         1.5.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo apply_filters( 'appsero_client_license_form_action', $url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
