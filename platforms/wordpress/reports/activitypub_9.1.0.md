# Vulnerability Scan Report — `activitypub` v9.1.0

- Generated: 2026-07-25 15:28:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a06a2e1530c903f4e37a3376e92cecf65e376e76d2440f593d96c2d36cf3880c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/wp-admin/import/class-blocklist.php:315` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $file_path)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/wp-admin/import/class-blocklist.php
+++ b/includes/wp-admin/import/class-blocklist.php
@@ -315 +315 @@
+		// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 		$content = \file_get_contents( $file_path );
```

### 🟡 XSS — `includes/wp-admin/import/class-starter-kit.php:578` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/wp-admin/import/class-starter-kit.php
+++ b/includes/wp-admin/import/class-starter-kit.php
@@ -578 +578 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 <input type="url" id="import_url" name="import_url" size="50" class="code" placeholder="https://example.com/starter-kit.json" value="<?php echo \esc_attr( $url ); ?>" required />
```

### 🟢 HEADER_INJECTION — `includes/rest/class-actors-controller.php:110` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/rest/class-actors-controller.php
+++ b/includes/rest/class-actors-controller.php
@@ -110 +110 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Content-Type', 'application/activity+json; charset=' . \get_option( 'blog_charset' ) );
```

### 🟢 HEADER_INJECTION — `includes/rest/class-collections-controller.php:104` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/rest/class-collections-controller.php
+++ b/includes/rest/class-collections-controller.php
@@ -104 +104 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Content-Type', 'application/activity+json; charset=' . \get_option( 'blog_charset' ) );
```

### 🟢 OPEN_REDIRECT — `includes/rest/class-outbox-controller.php:521` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/rest/class-outbox-controller.php
+++ b/includes/rest/class-outbox-controller.php
@@ -521 +521 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 $response->header( 'Location', $result['id'] ?? $outbox_item->guid );
```

### 🟢 HEADER_INJECTION — `includes/rest/class-outbox-controller.php:521` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/rest/class-outbox-controller.php
+++ b/includes/rest/class-outbox-controller.php
@@ -521 +521 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Location', $result['id'] ?? $outbox_item->guid );
```

### 🟢 HEADER_INJECTION — `includes/rest/class-proxy-controller.php:176` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/rest/class-proxy-controller.php
+++ b/includes/rest/class-proxy-controller.php
@@ -176 +176 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Content-Type', 'application/activity+json; charset=' . \get_option( 'blog_charset' ) );
```

### 🟢 HEADER_INJECTION — `includes/rest/class-proxy-controller.php:197` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/rest/class-proxy-controller.php
+++ b/includes/rest/class-proxy-controller.php
@@ -197 +197 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Content-Type', 'application/activity+json; charset=' . \get_option( 'blog_charset' ) );
```

### 🔵 FILE_UPLOAD — `includes/wp-admin/import/class-mastodon.php:125` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wp-admin/import/class-mastodon.php
+++ b/includes/wp-admin/import/class-mastodon.php
@@ -125 +125 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$upload = \wp_handle_upload( $_FILES['import'], $overrides );
```

### 🔵 FILE_UPLOAD — `includes/wp-admin/import/class-starter-kit.php:155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wp-admin/import/class-starter-kit.php
+++ b/includes/wp-admin/import/class-starter-kit.php
@@ -155 +155 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$upload = \wp_handle_upload( $_FILES['import'], $overrides );
```

## Cross-verified false positives

### ⚫ XSS — `includes/wp-admin/import/class-mastodon.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wp-admin/import/class-mastodon.php
+++ b/includes/wp-admin/import/class-mastodon.php
@@ -129 +129 @@
+			// FIX: esc_html( $upload['error'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo \esc_html( $upload['error'] ) . '</p>';
```

### ⚫ XSS — `includes/wp-admin/import/class-starter-kit.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wp-admin/import/class-starter-kit.php
+++ b/includes/wp-admin/import/class-starter-kit.php
@@ -158 +158 @@
+			// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 			\printf( '<p><strong>%s</strong><br />%s</p>', \esc_html( $error_message ), \esc_html( $upload['error'] ) );
```

---

```
======================================
Round Summary

Target:          activitypub
Version:         9.1.0
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 2
Root Cause:      $content = \file_get_contents( $file_path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
