# Vulnerability Scan Report — `custom-php-settings` v2.4.1

- Generated: 2026-08-12 02:42:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bda6d0f97254d80af1bd3ca6f3cf6cda8f4c38ccea3c72afc2a8279f3696b2cc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `src/Backend/views/cps-server-vars.php:11` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Backend/views/cps-server-vars.php
+++ b/src/Backend/views/cps-server-vars.php
@@ -11 +11 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo is_array($value) ? implode(',', $value) : esc_html($value); ?></td>
```

---

```
======================================
Round Summary

Target:          custom-php-settings
Version:         2.4.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <td><?php echo is_array($value) ? implode(',', $value) : esc_html($value); ?></t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
