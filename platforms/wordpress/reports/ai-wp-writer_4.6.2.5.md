# Vulnerability Scan Report — `ai-wp-writer` v4.6.2.5

- Generated: 2026-08-11 05:07:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a300dc674832264428a633c87a228bf0d8379d777e860f823216cd7bc60e7f6b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `class.assistant.php:186` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class.assistant.php
+++ b/class.assistant.php
@@ -186 +186 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('_ai_system_prompt', isset( $_POST['system_prompt'] ) ? 1 : 0 );
```

### 🔵 OPTIONS_WRITE — `class.assistant.php:590` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class.assistant.php
+++ b/class.assistant.php
@@ -590 +590 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('aiassist_gpt_key', sanitize_text_field( $_POST['key'] ) );
```

### ⚪ XSS — `tpl/options.php:42` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tpl/options.php
+++ b/tpl/options.php
@@ -42 +42 @@
+		// FIX: esc_html( $_COOKIE['_aiwriter_bell'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="ai-writer-banner-time <?php echo isset( $_COOKIE['_aiwriter_bell'] ) ? 'ai-writer-hide' : '' ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `class.assistant.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:assistcron`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** Authenticated ajax cron() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `class.assistant.php:127` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler cron is [NO-GUARD | HIGH] with guard=wp_ajax_assistcron,wp_ajax_nopriv_assistcron and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `class.assistant.php:1168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class.assistant.php
+++ b/class.assistant.php
@@ -1168 +1168 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $posts )   /* never interpolate raw */
 if( $posts = $wpdb->get_results( $sql ) ){
```

### ⚫ SQLI — `class.assistant.php:309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class.assistant.php
+++ b/class.assistant.php
@@ -309 +309 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $posts_ids )   /* never interpolate raw */
 			$posts_ids = $wpdb->get_col( $wpdb->prepare( $sql, (int) $_POST['cat'] ) );
```

### ⚫ XSS — `tpl/options.php:863` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/tpl/options.php
+++ b/tpl/options.php
@@ -863 +863 @@
+					// FIX: esc_html( $_POST['promocode'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="promocode" value="<?php echo isset( $_POST['promocode'] ) ? esc_attr( sanitize_text_field( $_POST['promocode'] ) ) : '' ?>" />
```

### ⚫ XSS — `tpl/workspace.php:457` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/tpl/workspace.php
+++ b/tpl/workspace.php
@@ -457 +457 @@
+		// FIX: esc_html( $_COOKIE['spent'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div><?php echo wp_kses_post( __('Spent on the article:', 'wp-ai-assistant') ) ?> <span id="aiassist-article-symbols"><?php echo number_format( ( isset( $_COOKIE['spent'] ) ? (int) $_COOKIE['spent'] : 0 ), 0, ' ', ' ' )?></span> <?php echo wp_kses_post( __('credits', 'wp-ai-assistant') ) ?></div>
```

### ⚫ XSS — `tpl/workspace.php:458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/tpl/workspace.php
+++ b/tpl/workspace.php
@@ -458 +458 @@
+		// FIX: esc_html( $_COOKIE['imgSpent'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div><?php echo wp_kses_post( __('Spent on image generation:', 'wp-ai-assistant') ) ?> <span id="images-article-symbols"><?php echo number_format( ( isset( $_COOKIE['imgSpent'] ) ? (int) $_COOKIE['imgSpent'] : 0 ), 0, ' ', ' ' )?></span> <?php echo wp_kses_post( __('credits', 'wp-ai-assistant') ) ?></div>
```

---

```
======================================
Round Summary

Target:          ai-wp-writer
Version:         4.6.2.5
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 5
Root Cause:      update_option('_ai_system_prompt', isset( $_POST['system_prompt'] ) ? 1 : 0 );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
