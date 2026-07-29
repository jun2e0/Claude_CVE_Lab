# Vulnerability Scan Report — `plausible-analytics` v2.6.0

- Generated: 2026-07-29 23:20:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `69f2c77a837bc614319a0bb3c742b82f7ee7d17f1da54f337fe4dd685d867811`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/Admin/Settings/Page.php:693` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Admin/Settings/Page.php
+++ b/src/Admin/Settings/Page.php
@@ -693 +693 @@
+// FIX: esc_html( $shared_link )   /* or esc_attr / wp_kses_post depending on context */
 src="<?php echo "{$shared_link}&embed=true&theme=light&background=transparent"; ?>"
```

### 🟡 XSS — `src/Admin/Settings/API.php:590` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Settings/API.php
+++ b/src/Admin/Settings/API.php
@@ -590 +590 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo call_user_func( [ $this, "render_{$type}_field" ], $field );
```

---

```
======================================
Round Summary

Target:          plausible-analytics
Version:         2.6.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      src="<?php echo "{$shared_link}&embed=true&theme=light&background=transparent"; 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
