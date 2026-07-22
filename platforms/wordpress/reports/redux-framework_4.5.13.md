# Vulnerability Scan Report — `redux-framework` v4.5.13

- Generated: 2026-07-22 12:17:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17b7ecd85d978bdd360144e4813b43a9cdc5e8e91980b25e8a8f8c1ab5ff7722`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `redux-core/inc/extensions/icon_select/class-redux-extension-icon-select.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/redux-core/inc/extensions/icon_select/class-redux-extension-icon-select.php
+++ b/redux-core/inc/extensions/icon_select/class-redux-extension-icon-select.php
@@ -121 +121 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'redux/extension/icon_select/' . $this->parent->args['opt_name'] . '/output', '<i title="' . esc_attr( $list ) . '" class="' . esc_attr( $class . ' ' . $list ) . '" /></i>', $list, $class, $select_text ); // phpcs:ignore WordPress.NamingConventions.ValidHookName, WordPress.Security.EscapeOutput
```

### ⚫ XSS — `redux-core/inc/extensions/color_scheme/class-redux-extension-color-scheme.php:579` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux-core'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/redux-core/inc/extensions/color_scheme/class-redux-extension-color-scheme.php
+++ b/redux-core/inc/extensions/color_scheme/class-redux-extension-color-scheme.php
@@ -579 +579 @@
+			// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 			echo $content; // phpcs:ignore WordPress.Security.EscapeOutput
```

---

```
======================================
Round Summary

Target:          redux-framework
Version:         4.5.13
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
