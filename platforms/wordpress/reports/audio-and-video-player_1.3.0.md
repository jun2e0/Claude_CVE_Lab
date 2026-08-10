# Vulnerability Scan Report — `audio-and-video-player` v1.3.0

- Generated: 2026-08-10 22:33:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c8f4f0b13127439ea56d987695a1003a4443860b1bf951592e445f797a38c77b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `codepeople-media-player.clss.php:571` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/codepeople-media-player.clss.php
+++ b/codepeople-media-player.clss.php
@@ -571 +571 @@
+// FIX: json_decode($config_tmp) OR unserialize($config_tmp, ['allowed_classes' => false])
 $config_tmp = unserialize( $player->config );
```

### 🟡 DESERIALIZE — `codepeople-media-player.clss.php:577` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/codepeople-media-player.clss.php
+++ b/codepeople-media-player.clss.php
@@ -577 +577 @@
+// FIX: json_decode($playlist_tmp) OR unserialize($playlist_tmp, ['allowed_classes' => false])
 $playlist_tmp     = unserialize( $player->playlist );
```

### 🟡 SSRF — `feedback/cp-feedback.php:72` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/feedback/cp-feedback.php
+++ b/feedback/cp-feedback.php
@@ -72 +72 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🔵 OPTIONS_WRITE — `codepeople-media-player.clss.php:262` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/codepeople-media-player.clss.php
+++ b/codepeople-media-player.clss.php
@@ -262 +262 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cpmp_play_all', isset( $_POST['cpmp_play_all'] ) ? 1 : 0 );
```

## Cross-verified false positives

### ⚫ XSS — `codepeople-media-player.clss.php:310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/codepeople-media-player.clss.php
+++ b/codepeople-media-player.clss.php
@@ -310 +310 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<form method="post" action="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_url( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) : ''; ?>">
```

### ⚫ XSS — `codepeople-media-player.clss.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/codepeople-media-player.clss.php
+++ b/codepeople-media-player.clss.php
@@ -374 +374 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<form method="post" action="<?php echo isset( $_SERVER['REQUEST_URI'] ) ? esc_url( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) : ''; ?>">
```

### ⚫ XSS — `codepeople-media-player.clss.php:398` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/codepeople-media-player.clss.php
+++ b/codepeople-media-player.clss.php
@@ -398 +398 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							<form method="post" action="<?php echo esc_url( ( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) . '#general-settings' ); ?>">
```

### ⚫ XSS — `codepeople-media-player.clss.php:419` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/codepeople-media-player.clss.php
+++ b/codepeople-media-player.clss.php
@@ -419 +419 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							<form method="post" action="<?php echo esc_url( ( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) . '#watermark-settings' ); ?>">
```

### ⚫ SQLI — `codepeople-media-player.clss.php:567` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/codepeople-media-player.clss.php
+++ b/codepeople-media-player.clss.php
@@ -567 +567 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $player )   /* never interpolate raw */
 				$player = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . $wpdb->prefix . CPMP_PLAYER . ' WHERE id=%d', @intval( $_POST['player_id'] ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### ⚫ XSS — `codepeople-media-player.clss.php:615` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/codepeople-media-player.clss.php
+++ b/codepeople-media-player.clss.php
@@ -615 +615 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				<form id="cpmp_media_player_form" method="post" action="<?php echo esc_url( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ); ?>">
```

### ⚫ XSS — `codepeople-media-player.clss.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/codepeople-media-player.clss.php
+++ b/codepeople-media-player.clss.php
@@ -634 +634 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a type="button" class="button-secondary" href="<?php echo esc_url( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ); ?>"><?php esc_html_e( 'Cancel', 'codepeople-media-player' ); ?></a>
```

### ⚫ XSS — `codepeople-media-player.clss.php:891` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/codepeople-media-player.clss.php
+++ b/codepeople-media-player.clss.php
@@ -891 +891 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a type="button" class="button-secondary" href="<?php echo esc_url( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ); ?>"><?php esc_html_e( 'Cancel', 'codepeople-media-player' ); ?></a>
```

---

```
======================================
Round Summary

Target:          audio-and-video-player
Version:         1.3.0
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 8
Root Cause:      $config_tmp = unserialize( $player->config );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
