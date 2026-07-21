# Vulnerability Scan Report — `affiliate-toolkit-starter` v3.8.8

- Generated: 2026-07-19 07:49:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `571f34faba27ce8816380e7b8362e74ea306f6625f0a47fcca8f5e406a048d3b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/atkp_basics.php:491` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/includes/atkp_basics.php
+++ b/includes/atkp_basics.php
@@ -491 +491 @@
+// FIX: use an allowlist; validate_file($image_url) and restrict to a known base dir
 readfile( $image_url ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile
```

### 🟠 LFI — `includes/atkp_basics.php:499` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/includes/atkp_basics.php
+++ b/includes/atkp_basics.php
@@ -499 +499 @@
+// FIX: use an allowlist; validate_file($cache_dir) and restrict to a known base dir
 readfile( $cache_dir . $filename ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile
```

### 🟠 SSRF — `includes/atkp_basics.php:503` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/atkp_basics.php
+++ b/includes/atkp_basics.php
@@ -503 +503 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $image_url, array(
```

### 🟠 LFI — `includes/atkp_basics.php:525` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/includes/atkp_basics.php
+++ b/includes/atkp_basics.php
@@ -525 +525 @@
+// FIX: use an allowlist; validate_file($cache_dir) and restrict to a known base dir
 readfile( $cache_dir . $filename ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile
```

### 🟠 LFI — `includes/atkp_basics.php:531` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/includes/atkp_basics.php
+++ b/includes/atkp_basics.php
@@ -531 +531 @@
+// FIX: use an allowlist; validate_file($image_url) and restrict to a known base dir
 readfile( $image_url ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile
```

### 🟠 DESERIALIZE — `includes/atkp_posttypes_shop.php:1247` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/atkp_posttypes_shop.php
+++ b/includes/atkp_posttypes_shop.php
@@ -1247 +1247 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = @unserialize($unval);
```

### 🟢 HEADER_INJECTION — `includes/atkp_basics.php:516` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/atkp_basics.php
+++ b/includes/atkp_basics.php
@@ -516 +516 @@
+// FIX: strip CR/LF and sanitize before header( $status_code )
 header( 'HTTP/1.1 ' . $status_code . ' Error' );
```

### 🟢 PATH_TRAVERSAL — `includes/atkp_basics.php:524` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/atkp_basics.php
+++ b/includes/atkp_basics.php
@@ -524 +524 @@
+// FIX: sanitize_file_name( basename( $cache_dir ) ) + base-dir containment check
 file_put_contents( $cache_dir . $filename, $image_data );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/atkp_newsletter_popup.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:atkp_subscribe_newsletter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_newsletter_subscription() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/atkp_newsletter_popup.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:atkp_dismiss_newsletter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_newsletter_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/atkp_tools_debug.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/atkp_tools_debug.php
+++ b/includes/atkp_tools_debug.php
@@ -199 +199 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			header( 'Location: ' . ( isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ OPEN_REDIRECT — `includes/atkp_tools_debug.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/atkp_tools_debug.php
+++ b/includes/atkp_tools_debug.php
@@ -244 +244 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			header( 'Location: ' . ( isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ OPEN_REDIRECT — `includes/atkp_tools_debug.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/atkp_tools_debug.php
+++ b/includes/atkp_tools_debug.php
@@ -282 +282 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			header( 'Location: ' . ( isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ HEADER_INJECTION — `includes/atkp_tools_debug.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/atkp_tools_debug.php
+++ b/includes/atkp_tools_debug.php
@@ -199 +199 @@
+			// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 			header( 'Location: ' . ( isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ HEADER_INJECTION — `includes/atkp_tools_debug.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/atkp_tools_debug.php
+++ b/includes/atkp_tools_debug.php
@@ -244 +244 @@
+			// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 			header( 'Location: ' . ( isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ HEADER_INJECTION — `includes/atkp_tools_debug.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/atkp_tools_debug.php
+++ b/includes/atkp_tools_debug.php
@@ -282 +282 @@
+			// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 			header( 'Location: ' . ( isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

---

```
======================================
Round Summary

Target:          affiliate-toolkit-starter
Version:         3.8.8
Finding:         lfi via readfile
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 6
Root Cause:      readfile( $image_url ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_s
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
