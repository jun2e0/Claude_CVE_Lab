# Vulnerability Scan Report — `bp-restrict` v1.5.4

- Generated: 2026-07-18 03:53:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `04259a4be6a6ed009d5503a5e1235be7c7e8d1265382eee6a0446698980377f1`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/options/inc/extensions/icon_select/class-redux-extension-icon-select.php:121` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/options/inc/extensions/icon_select/class-redux-extension-icon-select.php
+++ b/includes/options/inc/extensions/icon_select/class-redux-extension-icon-select.php
@@ -121 +121 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'redux/extension/icon_select/' . $this->parent->args['opt_name'] . '/output', '<i title="' . esc_attr( $list ) . '" class="' . esc_attr( $class . ' ' . $list ) . '" /></i>', $list, $class, $select_text ); // phpcs:ignore WordPress.NamingConventions.ValidHookName, WordPress.Security.EscapeOutput
```

### ⚪ XSS — `includes/options/inc/extensions/color_scheme/class-redux-extension-color-scheme.php:579` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/options/inc/extensions/color_scheme/class-redux-extension-color-scheme.php
+++ b/includes/options/inc/extensions/color_scheme/class-redux-extension-color-scheme.php
@@ -579 +579 @@
+			// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 			echo $content; // phpcs:ignore WordPress.Security.EscapeOutput
```

---

```
======================================
Round Summary

Target:          bp-restrict
Version:         1.5.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo apply_filters( 'redux/extension/icon_select/' . $this->parent->args['opt_na
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
