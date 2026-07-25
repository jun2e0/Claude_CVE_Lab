# Vulnerability Scan Report — `related-posts-thumbnails` v5.0.1

- Generated: 2026-07-25 06:27:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `90d22abfb6e2766c3093da702bd16079f5aa87c98925f28a9e80e704ce22c360`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `related-posts-thumbnails.php:706` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/related-posts-thumbnails.php
+++ b/related-posts-thumbnails.php
@@ -706 +706 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $dismiss_url; ?>">
```

### 🟠 XSS — `related-posts-thumbnails.php:713` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/related-posts-thumbnails.php
+++ b/related-posts-thumbnails.php
@@ -713 +713 @@
+// FIX: esc_html( $later_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $later_url; ?>">
```

### 🟠 XSS — `related-posts-thumbnails.php:720` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/related-posts-thumbnails.php
+++ b/related-posts-thumbnails.php
@@ -720 +720 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $dismiss_url; ?>">
```

### 🔵 XSS — `inc/rpt-settings.php:812` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/rpt-settings.php
+++ b/inc/rpt-settings.php
@@ -812 +812 @@
+									// FIX: esc_html( $relpoststh_default_image_url )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo empty( $relpoststh_default_image_url ) ? 'style="display:none;"' : ''; ?>
```

### ⚪ SSRF — `related-posts-thumbnails.php:183` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/related-posts-thumbnails.php
+++ b/related-posts-thumbnails.php
@@ -183 +183 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_head( $url, $request_args );
```

### ⚪ SSRF — `related-posts-thumbnails.php:193` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/related-posts-thumbnails.php
+++ b/related-posts-thumbnails.php
@@ -193 +193 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( $url, $request_args );
```

## Cross-verified false positives

### ⚫ XSS — `inc/rpt-settings.php:800` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/rpt-settings.php
+++ b/inc/rpt-settings.php
@@ -800 +800 @@
+									// FIX: esc_html( $relpoststh_default_image_url )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr( $relpoststh_default_image_url ); ?>"
```

### ⚫ XSS — `inc/rpt-settings.php:806` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/rpt-settings.php
+++ b/inc/rpt-settings.php
@@ -806 +806 @@
+									// FIX: esc_html( $relpoststh_default_image_url )   /* or esc_attr / wp_kses_post depending on context */
 									src="<?php echo esc_url( $relpoststh_default_image_url ); ?>"
```

---

```
======================================
Round Summary

Target:          related-posts-thumbnails
Version:         5.0.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      <a href="<?php echo $dismiss_url; ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
