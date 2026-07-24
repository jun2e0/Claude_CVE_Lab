# Vulnerability Scan Report — `all-in-one-video-gallery` v4.9.0

- Generated: 2026-07-24 07:27:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f695a7c641d01b6b7ecd06a2353b97e15a03fa1a290085453d3e1cc9c23d9059`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### ⚪ HEADER_INJECTION — `includes/helpers/functions.php:2861` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/functions.php
+++ b/includes/helpers/functions.php
@@ -2861 +2861 @@
+			// FIX: strip CR/LF and sanitize before header( $visited )
 			setcookie( 'aiovg_videos_views', implode( '|', $visited ), time() + ( 86400 * 30 ), COOKIEPATH, COOKIE_DOMAIN );
```

### ⚪ HEADER_INJECTION — `public/likes.php:286` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/likes.php
+++ b/public/likes.php
@@ -286 +286 @@
+					// FIX: strip CR/LF and sanitize before header( $liked )
 					setcookie( 'aiovg_videos_likes', implode( '|', $liked ), time() + ( 86400 * 30 ), COOKIEPATH, COOKIE_DOMAIN );
```

### ⚪ HEADER_INJECTION — `public/likes.php:331` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/likes.php
+++ b/public/likes.php
@@ -331 +331 @@
+					// FIX: strip CR/LF and sanitize before header( $disliked )
 					setcookie( 'aiovg_videos_dislikes', implode( '|', $disliked ), time() + ( 86400 * 30 ), COOKIEPATH, COOKIE_DOMAIN );
```

### ⚪ HEADER_INJECTION — `public/likes.php:379` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/likes.php
+++ b/public/likes.php
@@ -379 +379 @@
+					// FIX: strip CR/LF and sanitize before header( $liked )
 					setcookie( 'aiovg_videos_likes', implode( '|', $liked ), time() + ( 86400 * 30 ), COOKIEPATH, COOKIE_DOMAIN );
```

### ⚪ HEADER_INJECTION — `public/likes.php:427` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/likes.php
+++ b/public/likes.php
@@ -427 +427 @@
+					// FIX: strip CR/LF and sanitize before header( $disliked )
 					setcookie( 'aiovg_videos_dislikes', implode( '|', $disliked ), time() + ( 86400 * 30 ), COOKIEPATH, COOKIE_DOMAIN );
```

### ⚪ LFI — `public/videos.php:400` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/videos.php
+++ b/public/videos.php
@@ -400 +400 @@
+			// FIX: use an allowlist; validate_file($attributes['include']) and restrict to a known base dir
 			$attributes['include'] = $liked;
```

### ⚪ LFI — `public/videos.php:455` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/videos.php
+++ b/public/videos.php
@@ -455 +455 @@
+			// FIX: use an allowlist; validate_file($attributes['include']) and restrict to a known base dir
 			$attributes['include'] = $disliked;
```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/class-freemius.php:25444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25444 +25444 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -82 +82 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `public/templates/player-email-capture.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/player-email-capture.php
+++ b/public/templates/player-email-capture.php
@@ -278 +278 @@
+	// FIX: esc_html( $image_url )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="aiovg-email-capture"<?php if ( ! empty( $image_url ) ) : ?> style="background-image: url('<?php echo esc_url( $image_url ); ?>')"<?php endif; ?>>
```

### ⚫ XSS — `public/templates/player-gdpr.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/player-gdpr.php
+++ b/public/templates/player-gdpr.php
@@ -166 +166 @@
+	// FIX: esc_html( $image )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="aiovg-privacy-wrapper"<?php if ( ! empty( $image ) ) : ?> style="background-image: url('<?php echo esc_url( $image ); ?>')"<?php endif; ?>>
```

### ⚫ XSS — `public/templates/player-restricted.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/player-restricted.php
+++ b/public/templates/player-restricted.php
@@ -120 +120 @@
+	// FIX: esc_html( $image )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="aiovg-restricted-wrapper"<?php if ( ! empty( $image ) ) : ?> style="background-image: url('<?php echo esc_url( $image ); ?>')"<?php endif; ?>>
```

### ⚫ XSS — `public/templates/search-form-template-compact.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form-template-compact.php
+++ b/public/templates/search-form-template-compact.php
@@ -33 +33 @@
+			// FIX: esc_html( $_GET['vi'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="vi" class="aiovg-form-control" placeholder="<?php esc_attr_e( 'Search Videos', 'all-in-one-video-gallery' ); ?>" value="<?php echo isset( $_GET['vi'] ) ? esc_attr( stripslashes( $_GET['vi'] ) ) : ''; ?>" />
```

### ⚫ XSS — `public/templates/search-form-template-horizontal.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form-template-horizontal.php
+++ b/public/templates/search-form-template-horizontal.php
@@ -44 +44 @@
+				// FIX: esc_html( $_GET['vi'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="vi" class="aiovg-form-control" placeholder="<?php esc_attr_e( 'Enter your Keyword', 'all-in-one-video-gallery' ); ?>" value="<?php echo isset( $_GET['vi'] ) ? esc_attr( stripslashes( $_GET['vi'] ) ) : ''; ?>" />
```

### ⚫ XSS — `public/templates/search-form-template-vertical.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/search-form-template-vertical.php
+++ b/public/templates/search-form-template-vertical.php
@@ -44 +44 @@
+				// FIX: esc_html( $_GET['vi'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="vi" class="aiovg-form-control" placeholder="<?php esc_attr_e( 'Enter your Keyword', 'all-in-one-video-gallery' ); ?>" value="<?php echo isset( $_GET['vi'] ) ? esc_attr( stripslashes( $_GET['vi'] ) ) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          all-in-one-video-gallery
Version:         4.9.0
Finding:         header_injection via setcookie
Status:          needs_review
Candidates:      7  FalsePositives(x-verified): 8
Root Cause:      setcookie( 'aiovg_videos_views', implode( '|', $visited ), time() + ( 86400 * 30
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
