# Vulnerability Scan Report — `videowhisper-live-streaming-integration` v7.3.1

- Generated: 2026-07-18 07:20:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ec8d23e96f2b967a39d9256ef35cfc9595c9982418f5de18a9e38e8717b86e55`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/h5videochat.php:389` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/h5videochat.php
+++ b/inc/h5videochat.php
@@ -389 +389 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($result);
```

### 🟡 LFI — `inc/options.php:2890` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/options.php
+++ b/inc/options.php
@@ -2890 +2890 @@
+// FIX: use an allowlist; validate_file($streamFile) and restrict to a known base dir
 if ( file_exists($streamFile) ) $addressFile = file_get_contents( $streamFile );
```

### 🟡 SSRF — `inc/restream.php:635` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/restream.php
+++ b/inc/restream.php
@@ -635 +635 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $apiUrl, array(
```

### 🟡 XSS — `inc/shortcodes.php:3453` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -3453 +3453 @@
+// FIX: esc_html( $videoCode )   /* or esc_attr / wp_kses_post depending on context */
 echo $videoCode;
```

### 🟡 XSS — `videowhisper_streaming.php:3082` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/videowhisper_streaming.php
+++ b/videowhisper_streaming.php
@@ -3082 +3082 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### 🟡 XSS — `videowhisper_streaming.php:7179` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/videowhisper_streaming.php
+++ b/videowhisper_streaming.php
@@ -7179 +7179 @@
+// FIX: esc_html( $users )   /* or esc_attr / wp_kses_post depending on context */
 echo 'VideoWhisper=1&usersCount=' . count( $users ) . wp_kses_post( "&controlUsers=$controlUsersS&controlSessions=$controlSessionsS" );
```

### 🔵 XSS — `inc/options.php:6494` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/options.php
+++ b/inc/options.php
@@ -6494 +6494 @@
+			// FIX: esc_html( $show_details )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="submit" name="show_details" value="' . ($show_details ? 'Hide Details' : 'Show Details') . '" class="button">';
```

### 🔵 XSS — `inc/options.php:7445` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/options.php
+++ b/inc/options.php
@@ -7445 +7445 @@
+				// FIX: esc_html( $edit_file )   /* or esc_attr / wp_kses_post depending on context */
 				echo 'userHome:"",filename:' . wp_json_encode( $edit_file ) . ',rtmpServer:' . wp_json_encode( $options['videowhisperRTMP'] ?? ( $options['rtmp_server'] ?? '' ) ) . ',accountName:' . wp_json_encode( $account ) . ',broadcastPin:' . wp_json_encode( $options['broadcastPin'] ?? '' ) . ',readOnlyChannel:false,';
```

## Cross-verified false positives

### ⚫ XSS — `inc/options.php:1676` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/options.php
+++ b/inc/options.php
@@ -1676 +1676 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" action="<?php echo esc_url( wp_nonce_url( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) ), 'vwsec' ) ); ?>">
```

### ⚫ XSS — `inc/options.php:2350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/options.php
+++ b/inc/options.php
@@ -2350 +2350 @@
+					// FIX: esc_html( $_SERVER['HTTP_CONNECTION'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<br>Connection: ' . esc_html( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CONNECTION'] ?? '' ) ) );
```

### ⚫ XSS — `inc/options.php:2352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/options.php
+++ b/inc/options.php
@@ -2352 +2352 @@
+					// FIX: esc_html( $_SERVER['HTTP_USER_AGENT'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<br>Client Browser: ' . esc_html( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) ) );
```

### ⚫ XSS — `inc/options.php:7337` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/options.php
+++ b/inc/options.php
@@ -7337 +7337 @@
+				// FIX: esc_html( $account )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<tr><th style="width:180px;">Account</th><td><code>' . esc_html( $account ?: '(not set)' ) . '</code></td></tr>';
```

---

```
======================================
Round Summary

Target:          videowhisper-live-streaming-integration
Version:         7.3.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 4
Root Cause:      echo wp_json_encode($result);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
