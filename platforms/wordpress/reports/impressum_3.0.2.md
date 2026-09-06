# Vulnerability Scan Report — `impressum` v3.0.2

- Generated: 2026-09-06 22:36:38Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `85f3de630b6edb5b7cbc2ea76a3fc77969cdc624514ae3889447a523747a21d2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `inc/class-admin.php:616` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-admin.php
+++ b/inc/class-admin.php
@@ -616 +616 @@
+// FIX: esc_html( $referer )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="_wp_http_referer" value="<?= \esc_url( $referer ); ?>" />
```

### ⚫ XSS — `inc/class-admin.php:627` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-admin.php
+++ b/inc/class-admin.php
@@ -627 +627 @@
+// FIX: esc_html( $tab['slug'] )   /* or esc_attr / wp_kses_post depending on context */
 <button type="button" id="tab-<?= \esc_attr( $tab['slug'] ); ?>" data-tab="<?= \esc_attr( $tab['slug'] ); ?>" class="nav-tab<?= $is_active_tab ? ' nav-tab-active' : ''; ?>" role="tab" aria-selected="<?= $is_active_tab ? 'true' : 'false'; ?>" data-slug="<?= \esc_attr( $tab['slug'] ); ?>" tabindex="<?= $is_active_tab ? '0' : '-1'; ?>"><?= \esc_html( $tab['title'] ); ?></button>
```

### ⚫ XSS — `inc/class-admin.php:636` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-admin.php
+++ b/inc/class-admin.php
@@ -636 +636 @@
+// FIX: esc_html( $tab['slug'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="nav-tab__content--' . \esc_attr( $tab['slug'] ) . '" class="nav-tab__content" role="tabpanel" aria-labelledby="tab-' . \esc_attr( $tab['slug'] ) . '"' . ( ! $is_active_tab ? ' hidden' : '' ) . ' tabindex="' . ( $is_active_tab ? '0' : '-1' ) . '">' . $tab['content'] . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

---

```
======================================
Round Summary

Target:          impressum
Version:         3.0.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
