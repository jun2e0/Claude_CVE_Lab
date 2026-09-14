# Vulnerability Scan Report — `wp-theme-test` v1.2.1

- Generated: 2026-09-14 04:06:11Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0b5511cdf28d1e0718c7954f8d8824e627e531375b6a3183e0485b6de9601e85`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `classes/class.admin.php:224` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class.admin.php
+++ b/classes/class.admin.php
@@ -224 +224 @@
+// FIX: esc_html( $_SERVER['REMOTE_ADDR'] )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="ip_list" rows="4" cols="60" placeholder="123.45.678.90&#13;&#10;<?php echo $_SERVER['REMOTE_ADDR']; ?>">
```

### 🟡 XSS — `classes/class.admin.php:229` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class.admin.php
+++ b/classes/class.admin.php
@@ -229 +229 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php $this->e('Your current IP is:'); echo $_SERVER['REMOTE_ADDR']; ?>
```

---

```
======================================
Round Summary

Target:          wp-theme-test
Version:         1.2.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <textarea name="ip_list" rows="4" cols="60" placeholder="123.45.678.90&#13;&#10;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
