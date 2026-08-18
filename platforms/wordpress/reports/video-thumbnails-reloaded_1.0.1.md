# Vulnerability Scan Report — `video-thumbnails-reloaded` v1.0.1

- Generated: 2026-08-18 07:11:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c829ee33ec433cea041343fb56aea514d26ebc208216d0dcaa967cc7699caccc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 8 |
| 🟣 authz_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `php/class-video-thumbnails-settings.php:242` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/class-video-thumbnails-settings.php
+++ b/php/class-video-thumbnails-settings.php
@@ -242 +242 @@
+// FIX: esc_html( $test_case['name'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<td><strong>' . $test_case['name'] . '</strong></td>';
```

### 🟡 XSS — `php/class-video-thumbnails-settings.php:250` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/class-video-thumbnails-settings.php
+++ b/php/class-video-thumbnails-settings.php
@@ -250 +250 @@
+// FIX: esc_html( $error_string )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="error"><p>' . $error_string . '</p></div>';
```

### 🟡 XSS — `php/class-video-thumbnails-settings.php:269` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/class-video-thumbnails-settings.php
+++ b/php/class-video-thumbnails-settings.php
@@ -269 +269 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="' . $result . '">' . __( 'View Image', 'video-thumbnails' ) . '</a>';
```

### 🟡 XSS — `php/class-video-thumbnails-settings.php:347` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/class-video-thumbnails-settings.php
+++ b/php/class-video-thumbnails-settings.php
@@ -347 +347 @@
+// FIX: esc_html( $new_thumbnail )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><span style="color:red;">&#10006;</span> ' . __( 'Error Details:', 'video-thumbnails' ) . ' ' . $new_thumbnail->get_error_message() . '</p>';
```

### 🟡 SSRF — `php/class-video-thumbnails-settings.php:350` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/class-video-thumbnails-settings.php
+++ b/php/class-video-thumbnails-settings.php
@@ -350 +350 @@
+// FIX: wp_http_validate_url( $remote_response ) + host allowlist before the request
 $remote_response = wp_remote_head( $new_thumbnail );
```

### 🟡 XSS — `php/class-video-thumbnails-settings.php:354` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/class-video-thumbnails-settings.php
+++ b/php/class-video-thumbnails-settings.php
@@ -354 +354 @@
+// FIX: esc_html( $remote_response )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p>' . __( 'Error Details:', 'video-thumbnails' ) . ' ' . $remote_response->get_error_message() . '</p>';
```

### 🟡 XSS — `php/class-video-thumbnails-settings.php:358` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/class-video-thumbnails-settings.php
+++ b/php/class-video-thumbnails-settings.php
@@ -358 +358 @@
+// FIX: esc_html( $new_thumbnail )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p>' . __( 'Thumbnail URL:', 'video-thumbnails' ) . ' <a href="' . $new_thumbnail . '" target="_blank">' . $new_thumbnail . '</a>';
```

### 🟡 XSS — `php/class-video-thumbnails-settings.php:362` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/php/class-video-thumbnails-settings.php
+++ b/php/class-video-thumbnails-settings.php
@@ -362 +362 @@
+// FIX: esc_html( $new_thumbnail )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><img src="' . $new_thumbnail . '" style="max-width: 500px;"></p>';
```

### 🔵 XSS — `php/class-video-thumbnails-settings.php:596` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/php/class-video-thumbnails-settings.php
+++ b/php/class-video-thumbnails-settings.php
@@ -596 +596 @@
+							// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<div data-security="' . $nonce . '" id="' . $provider->service_slug . '-provider-test" class="single-provider-test-results">';
```

### 🟣 BROKEN_ACCESS_CONTROL — `video-thumbnails.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:reset_video_thumbnail`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_reset_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `php/class-video-thumbnails-settings.php:597` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/class-video-thumbnails-settings.php
+++ b/php/class-video-thumbnails-settings.php
@@ -597 +597 @@
+								// FIX: esc_html( $provider )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<h3>' . $provider->service_name . ' <input type="submit" data-provider-slug="' . $provider->service_slug . '" class="button-primary retest-video-provider video-thumbnails-test-button" value="' . esc_attr__( 'Waiting...', 'video-thumbnails' ) . '" /></h3>';
```

---

```
======================================
Round Summary

Target:          video-thumbnails-reloaded
Version:         1.0.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      10  FalsePositives(x-verified): 1
Root Cause:      echo '<td><strong>' . $test_case['name'] . '</strong></td>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
