# Vulnerability Scan Report — `wpc-variation-bulk-editor` v1.2.8

- Generated: 2026-07-17 08:53:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `36867c18a8ee045a01b2c438c5e6671124042c4d6643b65ee66a9d9aba07835d`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-backend.php:181` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-backend.php
+++ b/includes/class-backend.php
@@ -181 +181 @@
+// FIX: esc_html( $variations )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf( /* translators: count */ _n( '%s variation will be affected', '%s variations will be affected', count( $variations ), 'wpc-variation-bulk-editor' ), '<strong>' . count( $variations ) . '</strong>' ) . self::get_ids( $variations );
```

---

```
======================================
Round Summary

Target:          wpc-variation-bulk-editor
Version:         1.2.8
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo sprintf( /* translators: count */ _n( '%s variation will be affected', '%s 
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
