# Vulnerability Scan Report — `bp-classic` v1.4.1

- Generated: 2026-07-27 12:12:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ba0f9983341553b887f68d8708c98a8f286c9b50cde17f1e4ffccd403c3afa2f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 8 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `themes/bp-default/_inc/ajax.php:1031` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/_inc/ajax.php
+++ b/themes/bp-default/_inc/ajax.php
@@ -1031 +1031 @@
+// FIX: esc_html( $username )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span id="link-' . esc_attr( $username ) . '" href="' . bp_core_get_user_domain( $user_id ) . '"></span>' . bp_core_fetch_avatar( array( 'item_id' => $user_id, 'type' => 'thumb', 'width' => 15, 'height' => 15, 'alt' => $ud->display_name ) ) . ' &nbsp;' . bp_core_get_user_displayname( $user_id ) . ' (' . esc_html( $username ) . ')' . "\n";
```

### 🔵 XSS — `themes/bp-default/_inc/ajax.php:296` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/_inc/ajax.php
+++ b/themes/bp-default/_inc/ajax.php
@@ -296 +296 @@
+		// FIX: esc_html( $activity_id )   /* or esc_attr / wp_kses_post depending on context */
 		exit( '-1<div id="message" class="error bp-ajax-message"><p>' . $activity_id->get_error_message() . '</p></div>' );
```

### 🔵 LFI — `themes/bp-default/_inc/ajax.php:299` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/_inc/ajax.php
+++ b/themes/bp-default/_inc/ajax.php
@@ -299 +299 @@
+	// FIX: use an allowlist; validate_file($activity_id) and restrict to a known base dir
 	if ( bp_has_activities ( 'include=' . $activity_id ) ) {
```

### 🔵 XSS — `themes/bp-default/_inc/ajax.php:623` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/_inc/ajax.php
+++ b/themes/bp-default/_inc/ajax.php
@@ -623 +623 @@
+		// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<li id="uid-' . $user->id . '">';
```

### 🔵 XSS — `themes/bp-default/_inc/ajax.php:624` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/_inc/ajax.php
+++ b/themes/bp-default/_inc/ajax.php
@@ -624 +624 @@
+		// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 		echo $user->avatar_thumb;
```

### 🔵 XSS — `themes/bp-default/_inc/ajax.php:625` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/_inc/ajax.php
+++ b/themes/bp-default/_inc/ajax.php
@@ -625 +625 @@
+		// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<h4>' . $user->user_link . '</h4>';
```

### 🔵 XSS — `themes/bp-default/_inc/ajax.php:626` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/_inc/ajax.php
+++ b/themes/bp-default/_inc/ajax.php
@@ -626 +626 @@
+		// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<span class="activity">' . esc_attr( $user->last_active ) . '</span>';
```

### 🔵 XSS — `themes/bp-default/_inc/ajax.php:632` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/_inc/ajax.php
+++ b/themes/bp-default/_inc/ajax.php
@@ -632 +632 @@
+			// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<p class="description">' . sprintf( __( '%s has previously requested to join this group. Sending an invitation will automatically add the member to the group.', 'bp-classic' ), $user->user_link ) . '</p>';
```

### 🔵 XSS — `themes/bp-default/_inc/ajax.php:873` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/_inc/ajax.php
+++ b/themes/bp-default/_inc/ajax.php
@@ -873 +873 @@
+				// FIX: esc_html( $_REQUEST['content'] )   /* or esc_attr / wp_kses_post depending on context */
 				<?php echo stripslashes( apply_filters( 'bp_get_the_thread_message_content', $_REQUEST['content'] ) ); ?>
```

## Cross-verified false positives

### ⚫ XSS — `themes/bp-default/activity/post-form.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/activity/post-form.php
+++ b/themes/bp-default/activity/post-form.php
@@ -30 +30 @@
+			// FIX: esc_html( $_GET['r'] )   /* or esc_attr / wp_kses_post depending on context */
 			<textarea name="whats-new" id="whats-new" class="bp-suggestions" cols="50" rows="10"><?php if ( isset( $_GET['r'] ) ) : ?>@<?php echo esc_textarea( $_GET['r'] ); ?> <?php endif; ?></textarea>
```

### ⚫ XSS — `themes/bp-default/functions.php:736` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/functions.php
+++ b/themes/bp-default/functions.php
@@ -736 +736 @@
+	// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="redirect_to" value="<?php echo esc_url( $redirect_to ); ?>" />
```

### ⚫ XSS — `themes/bp-default/header.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/bp-default/header.php
+++ b/themes/bp-default/header.php
@@ -26 +26 @@
+							// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" id="search-terms" name="search-terms" value="<?php echo isset( $_REQUEST['s'] ) ? esc_attr( $_REQUEST['s'] ) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          bp-classic
Version:         1.4.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 3
Root Cause:      echo '<span id="link-' . esc_attr( $username ) . '" href="' . bp_core_get_user_d
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
