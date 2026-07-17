# Vulnerability Scan Report — `wp-super-cache` v3.1.1

- Generated: 2026-07-17 02:40:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bddc3b7a94e0b3f56bdd9d2d38c68ad6358119379a3d24d456ec94c24c24aac1`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wp-cache.php:2593` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches printf with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-cache.php
+++ b/wp-cache.php
@@ -2593 +2593 @@
+				// FIX: esc_html( $supercacheuri )   /* or esc_attr / wp_kses_post depending on context */
 				printf( __( "Deleting supercache file: <strong>%s</strong><br />", 'wp-super-cache' ), $supercacheuri );
```

### 🟡 XSS — `partials/debug.php:51` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/partials/debug.php
+++ b/partials/debug.php
@@ -51 +51 @@
+// FIX: esc_html( $wp_cache_debug_ip )   /* or esc_attr / wp_kses_post depending on context */
 echo "<tr><th>" . __( 'IP Address', 'wp-super-cache' ) . "</th><td> <input type='text' size='20' name='wp_cache_debug_ip' value='{$wp_cache_debug_ip}' /> " . sprintf( __( '(only log requests from this IP address. Your IP is %s)', 'wp-super-cache' ), $_SERVER[ 'REMOTE_ADDR' ] ) . "</td></tr>";
```

### ⚪ PATH_TRAVERSAL — `wp-cache.php:1560` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-cache.php
+++ b/wp-cache.php
@@ -1560 +1560 @@
+			// FIX: sanitize_file_name( basename( $page ) ) + base-dir containment check
 			@unlink( trailingslashit( ABSPATH . $page ) . "index.html" );
```

### ⚪ SSRF — `wp-cache.php:2159` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-cache.php
+++ b/wp-cache.php
@@ -2159 +2159 @@
+		// FIX: wp_http_validate_url( $page ) + host allowlist before the request
 		$page = wp_remote_get( home_url( "/wp-content/cache/" ) );
```

## Cross-verified false positives

### ⚫ XSS — `wp-cache.php:2619` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-cache.php
+++ b/wp-cache.php
@@ -2619 +2619 @@
+						// FIX: esc_html( $deleteuri )   /* or esc_attr / wp_kses_post depending on context */
 						printf( __( "Deleting wp-cache file: <strong>%s</strong><br />", 'wp-super-cache' ), esc_html( $deleteuri ) );
```

---

```
======================================
Round Summary

Target:          wp-super-cache
Version:         3.1.1
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      printf( __( "Deleting supercache file: <strong>%s</strong><br />", 'wp-super-cac
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
