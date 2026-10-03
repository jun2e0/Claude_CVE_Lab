# Vulnerability Scan Report — `pomo-editor` v1.4.2

- Generated: 2026-10-03 08:11:10Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5da4be57fd37b0a96aa34997f74af98deed5526cd45424962164733176c08fe5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-pomoeditor-manager.php:323` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-pomoeditor-manager.php
+++ b/includes/class-pomoeditor-manager.php
@@ -323 +323 @@
+			// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="pofile" value="<?php echo $file; ?>" />
```

### 🟠 XSS — `includes/class-pomoeditor-manager.php:341` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-pomoeditor-manager.php
+++ b/includes/class-pomoeditor-manager.php
@@ -341 +341 @@
+// FIX: esc_html( $revert_link )   /* or esc_attr / wp_kses_post depending on context */
 (<a href="<?php echo $revert_link; ?>" id="pomoeditor_revert" class="hide-if-no-js"><?php _e( 'Revert', 'pomo-editor' ); ?></a>)
```

### 🟡 XSS — `includes/class-pomoeditor-manager.php:348` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-pomoeditor-manager.php
+++ b/includes/class-pomoeditor-manager.php
@@ -348 +348 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 printf( __( '<strong>Package:</strong> %1$s (%2$s)', 'pomo-editor' ), $project->package( 'name' ), $project->package( 'type' ) ); ?>
```

### 🟡 XSS — `includes/class-pomoeditor-manager.php:352` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-pomoeditor-manager.php
+++ b/includes/class-pomoeditor-manager.php
@@ -352 +352 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 printf( __( '<strong>Language:</strong> %1$s', 'pomo-editor' ), $project->language() ); ?>
```

### 🔵 LFI — `includes/class-pomoeditor-manager.php:155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-pomoeditor-manager.php
+++ b/includes/class-pomoeditor-manager.php
@@ -155 +155 @@
+				// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 				$file = $project->file();
```

### 🔵 XSS — `includes/class-pomoeditor-manager.php:328` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-pomoeditor-manager.php
+++ b/includes/class-pomoeditor-manager.php
@@ -328 +328 @@
+			// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 			printf( __( 'Editing: <code>%s</code>', 'pomo-editor' ), $file ); ?></h2>
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/class-pomoeditor-manager.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-pomoeditor-manager.php
+++ b/includes/class-pomoeditor-manager.php
@@ -185 +185 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $file, home_url() ) )
 			wp_redirect( admin_url( "tools.php?page=pomo-editor&pofile={$file}&{$notice}=true" ) );
```

---

```
======================================
Round Summary

Target:          pomo-editor
Version:         1.4.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      <input type="hidden" name="pofile" value="<?php echo $file; ?>" />
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
