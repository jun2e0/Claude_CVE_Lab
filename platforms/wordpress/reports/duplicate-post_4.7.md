# Vulnerability Scan Report — `duplicate-post` v4.7

- Generated: 2026-07-17 02:24:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ec1cfbe139d1cc42a144ec4fc4abdd3262c362704a02d4e77a6e3c55f72899c5`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |

> Knowledge base has 6 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `src/handlers/check-changes-handler.php:116` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/handlers/check-changes-handler.php
+++ b/src/handlers/check-changes-handler.php
@@ -116 +116 @@
+// FIX: esc_html( $post_edit_link )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo \esc_url( $post_edit_link ); ?>"><?php \esc_html_e( '&larr; Return to editor', 'duplicate-post' ); ?></a>
```

### 🟡 XSS — `src/handlers/check-changes-handler.php:169` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/handlers/check-changes-handler.php
+++ b/src/handlers/check-changes-handler.php
@@ -169 +169 @@
+// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 <h3><?php echo \esc_html( $name ); ?></h3>
```

### 🟡 XSS — `src/handlers/check-changes-handler.php:171` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/handlers/check-changes-handler.php
+++ b/src/handlers/check-changes-handler.php
@@ -171 +171 @@
+// FIX: esc_html( $diff )   /* or esc_attr / wp_kses_post depending on context */
 echo $diff; // phpcs:ignore WordPress.Security.EscapeOutput
```

### 🟡 XSS — `src/ui/classic-editor.php:145` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/ui/classic-editor.php
+++ b/src/ui/classic-editor.php
@@ -145 +145 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 href="<?php echo \esc_url( $this->link_builder->build_new_draft_link( $post ) ); ?>"><?php \esc_html_e( 'Copy to a new draft', 'duplicate-post' ); ?>
```

### 🟡 XSS — `src/ui/classic-editor.php:174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/ui/classic-editor.php
+++ b/src/ui/classic-editor.php
@@ -174 +174 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <a class="submitduplicate duplication" href="<?php echo \esc_url( $this->link_builder->build_rewrite_and_republish_link( $post ) ); ?>"><?php \esc_html_e( 'Rewrite & Republish', 'duplicate-post' ); ?>
```

### 🟡 XSS — `src/ui/classic-editor.php:201` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/ui/classic-editor.php
+++ b/src/ui/classic-editor.php
@@ -201 +201 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <a class='button' href=<?php echo \esc_url( $this->link_builder->build_check_link( $post ) ); ?>>
```

---

```
======================================
Round Summary

Target:          duplicate-post
Version:         4.7
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      <a href="<?php echo \esc_url( $post_edit_link ); ?>"><?php \esc_html_e( '&larr; 
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
