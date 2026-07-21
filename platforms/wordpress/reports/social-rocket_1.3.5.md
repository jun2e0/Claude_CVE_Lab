# Vulnerability Scan Report — `social-rocket` v1.3.5

- Generated: 2026-07-17 08:49:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `187228e0cc210ab1eae2da131e9a95605042c6752b46b0e83a26267dc10ffc9b`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### 🔵 LFI — `admin/includes/class-social-rocket-admin.php:3770` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-social-rocket-admin.php
+++ b/admin/includes/class-social-rocket-admin.php
@@ -3770 +3770 @@
+					// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 					$settings = json_decode( file_get_contents( $import_file ), true );
```

### 🔵 LFI — `admin/includes/class-social-rocket-admin.php:3813` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-social-rocket-admin.php
+++ b/admin/includes/class-social-rocket-admin.php
@@ -3813 +3813 @@
+					// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 					$settings = json_decode( file_get_contents( $import_file ), true );
```

### ⚪ XSS — `admin/includes/class-social-rocket-admin.php:4934` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-social-rocket-admin.php
+++ b/admin/includes/class-social-rocket-admin.php
@@ -4934 +4934 @@
+		// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="_social_rocket_metabox" value="<?php echo $nonce; ?>" />
```

### ⚪ XSS — `admin/includes/class-social-rocket-admin.php:5125` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-social-rocket-admin.php
+++ b/admin/includes/class-social-rocket-admin.php
@@ -5125 +5125 @@
+		// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="_social_rocket_metabox" value="<?php echo $nonce; ?>" />
```

### ⚪ XSS — `admin/includes/class-social-rocket-admin.php:5126` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-social-rocket-admin.php
+++ b/admin/includes/class-social-rocket-admin.php
@@ -5126 +5126 @@
+		// FIX: esc_html( $term_id )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="social_rocket_edited_taxonomy" value="<?php echo $term_id; ?>" />
```

### ⚪ SSRF — `includes/class-social-rocket.php:2311` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-social-rocket.php
+++ b/includes/class-social-rocket.php
@@ -2311 +2311 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( $url, array( 'timeout' => 10 ) );
```

---

```
======================================
Round Summary

Target:          social-rocket
Version:         1.3.5
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $settings = json_decode( file_get_contents( $import_file ), true );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
