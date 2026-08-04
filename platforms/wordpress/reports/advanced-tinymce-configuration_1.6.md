# Vulnerability Scan Report — `advanced-tinymce-configuration` v1.6

- Generated: 2026-08-04 05:27:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b6862864972aaa4cf7078b46a1de3b464d69c5d077403db45aa940f2c023ff75`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `adv-mce-config.php:387` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adv-mce-config.php
+++ b/adv-mce-config.php
@@ -387 +387 @@
+// FIX: esc_html( $opt_field )   /* or esc_attr / wp_kses_post depending on context */
 <td class="names"><?php echo $opt_field; ?></td>
```

### 🟡 XSS — `adv-mce-config.php:425` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/adv-mce-config.php
+++ b/adv-mce-config.php
@@ -425 +425 @@
+// FIX: esc_html( $opt_field )   /* or esc_attr / wp_kses_post depending on context */
 <td class="names"><?php echo $opt_field; ?></td>
```

---

```
======================================
Round Summary

Target:          advanced-tinymce-configuration
Version:         1.6
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <td class="names"><?php echo $opt_field; ?></td>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
