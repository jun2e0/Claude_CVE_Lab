# Vulnerability Scan Report — `gptranslate` v2.34.6

- Generated: 2026-09-12 11:31:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `86415b5016d1a8023022c8a125bd347d704518a1c97d1a670560879d0769fe82`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🔵 OPEN_REDIRECT — `gptranslate.php:1835` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/gptranslate.php
+++ b/gptranslate.php
@@ -1835 +1835 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 			wp_redirect( html_entity_decode( $url ) );
```

### 🔵 LFI — `gptranslate.php:3223` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/gptranslate.php
+++ b/gptranslate.php
@@ -3223 +3223 @@
+	// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 	$file = fopen($tmp_name, 'r');
```

### 🔵 XXE — `gptranslate.php:3351` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `simplexml_load`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/gptranslate.php
+++ b/gptranslate.php
@@ -3351 +3351 @@
+	// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 	$xml = simplexml_load_file($tmp_name);
```

### 🔵 LFI — `gptranslate.php:3535` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/gptranslate.php
+++ b/gptranslate.php
@@ -3535 +3535 @@
+	// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 	$content = file_get_contents( $_FILES['gptranslate_settings_file']['tmp_name'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
```

### 🔶 FILE_UPLOAD — `gptranslate.php:1872` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in enqueue_frontend_scripts (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `gptranslate.php:3806` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=gptranslate_api_secret, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `gptranslate.php:3095` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/gptranslate.php
+++ b/gptranslate.php
@@ -3095 +3095 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_post($url, array(
```

### ⚫ LFI — `ajax-handler.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax-handler.php
+++ b/ajax-handler.php
@@ -71 +71 @@
+// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 $raw_input = file_get_contents('php://input');
```

### ⚫ LFI — `gptranslate.php:4281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gptranslate.php
+++ b/gptranslate.php
@@ -4281 +4281 @@
+			// FIX: use an allowlist; validate_file($rawInput) and restrict to a known base dir
 			$rawInput = file_get_contents( 'php://input' );
```

### ⚫ LFI — `gptranslate.php:4358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gptranslate.php
+++ b/gptranslate.php
@@ -4358 +4358 @@
+			// FIX: use an allowlist; validate_file($rawInput) and restrict to a known base dir
 			$rawInput = file_get_contents( 'php://input' );
```

### ⚫ XSS — `gptranslate.php:1675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gptranslate.php
+++ b/gptranslate.php
@@ -1675 +1675 @@
+	        		// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 	        		echo "<a " . wp_kses_post($class) . " href='" . esc_url($url) . "'>" . esc_html($i) . "</a> ";
```

---

```
======================================
Round Summary

Target:          gptranslate
Version:         2.34.6
Finding:         open_redirect via wp_redirect
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 5
Root Cause:      wp_redirect( html_entity_decode( $url ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
