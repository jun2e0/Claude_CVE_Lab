# Vulnerability Scan Report — `custom-php-settings` v2.4.2

- Generated: 2026-12-09 11:35:42Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `097ab21e996f882acfc086c0f4b7ee6ed815736cbdbb3df9c47777ac1386d738`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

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
Version:         2.4.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <td><?php echo is_array($value) ? implode(',', $value) : esc_html($value); ?></t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
