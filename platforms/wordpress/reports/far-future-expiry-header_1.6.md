# Vulnerability Scan Report — `far-future-expiry-header` v1.6

- Generated: 2026-08-06 06:50:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `75d5d1c67a45519e409c59afad591e0ef281a7758af55da26eae95045eb5d60e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `far-future-expiration-settings.php:130` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/far-future-expiration-settings.php
+++ b/far-future-expiration-settings.php
@@ -130 +130 @@
+// FIX: esc_html( $num_expiry_days )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" size="10" name="num-expiry-days" value="<?php echo $num_expiry_days; ?>" /> <span>(Days)</span>
```

### 🟢 XSS — `far-future-expiration.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/far-future-expiration.php
+++ b/far-future-expiration.php
@@ -139 +139 @@
+// FIX: esc_html( $active )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a class="nav-tab ' . $active . '" href="?page=' . $this->ffe_options_key . '&tab=' . $tab_key . '">' . $tab_caption . '</a>';
```

---

```
======================================
Round Summary

Target:          far-future-expiry-header
Version:         1.6
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <input type="text" size="10" name="num-expiry-days" value="<?php echo $num_expir
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
