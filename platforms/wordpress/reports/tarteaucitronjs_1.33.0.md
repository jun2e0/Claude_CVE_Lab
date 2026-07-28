# Vulnerability Scan Report — `tarteaucitronjs` v1.33.0

- Generated: 2026-07-28 23:29:43Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `a6a82d1cebcc891ad1e3a23c471e19e0fd8a163c48dc2db7a19eda403254bcd0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `Admin.php:129` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Admin.php
+++ b/Admin.php
@@ -129 +129 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="hidden" name="tarteaucitronLogout" />
```

### 🟡 XSS — `tarteaucitron.php:125` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tarteaucitron.php
+++ b/tarteaucitron.php
@@ -125 +125 @@
+// FIX: esc_html( $domain )   /* or esc_attr / wp_kses_post depending on context */
 echo '<script type="text/javascript" src="https://cdntag.tarteaucitron.io/load.js?domain='.$domain.'&uuid='.tac_sanitize(get_option('tarteaucitronUUID'), 'uuid').'"></script>';
```

---

```
======================================
Round Summary

Target:          tarteaucitronjs
Version:         1.33.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo '<input type="hidden" name="tarteaucitronLogout" />
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
