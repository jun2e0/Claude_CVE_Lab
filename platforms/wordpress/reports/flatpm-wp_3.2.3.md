# Vulnerability Scan Report — `flatpm-wp` v3.2.3

- Generated: 2026-08-12 04:08:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2d9a98a84437b602b446e7fb0eecfc18fd26686ad5319c0be3854b52caf19a3b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `ip.php:2` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ip.php
+++ b/ip.php
@@ -2 +2 @@
+// FIX: esc_html( $_SERVER['REMOTE_ADDR'] )   /* or esc_attr / wp_kses_post depending on context */
 echo filter_var( $_SERVER['REMOTE_ADDR'], FILTER_VALIDATE_IP );
```

### 🔶 XSS — `path/functions/flat-header_footer.php:12` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=flat_pm_header_footer)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `path/functions/flat-header_footer.php:23` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=flat_pm_header_footer)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          flatpm-wp
Version:         3.2.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo filter_var( $_SERVER['REMOTE_ADDR'], FILTER_VALIDATE_IP );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
