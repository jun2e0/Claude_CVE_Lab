# Vulnerability Scan Report — `woocommerce-google-adwords-conversion-tracking-tag` v1.63.0

- Generated: 2026-07-24 08:29:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af8b655df42ac7b948a1a7f9afc07254b95cff845e0be9cf0edcfb8ec929b222`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 8 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/pixels/google/pmw-gtg-proxy.php:1669` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [interprocedural (param $response)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/pmw-gtg-proxy.php
+++ b/includes/pixels/google/pmw-gtg-proxy.php
@@ -1669 +1669 @@
+			// FIX: strip CR/LF and sanitize before header( $body )
 			header( 'Content-Length: ' . strlen( $body ) );
```

### 🟠 XSS — `includes/pixels/google/pmw-gtg-proxy.php:1675` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $response)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/pmw-gtg-proxy.php
+++ b/includes/pixels/google/pmw-gtg-proxy.php
@@ -1675 +1675 @@
+		// FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
 		echo $body;
```

### 🟢 HEADER_INJECTION — `includes/admin/class-admin-rest.php:174` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -174 +174 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Content-Type', 'application/json');
```

### 🟢 HEADER_INJECTION — `includes/admin/class-admin-rest.php:181` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -181 +181 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Content-Disposition', 'attachment; filename="' . $filename . '"');
```

### 🟢 RCE — `includes/admin/class-validations.php:1781` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-validations.php
+++ b/includes/admin/class-validations.php
@@ -1781 +1781 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $method ) + allowlist
 if (!call_user_func([ self::class, $method ], $value)) {
```

### 🟢 HEADER_INJECTION — `includes/pixels/google/class-gtg-proxy.php:825` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $response)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/class-gtg-proxy.php
+++ b/includes/pixels/google/class-gtg-proxy.php
@@ -825 +825 @@
+// FIX: strip CR/LF and sanitize before header( $body_content )
 header( 'Content-Length: ' . strlen( $body_content ), true );
```

### 🟢 XSS — `includes/pixels/google/class-gtg-proxy.php:828` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $response)]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/class-gtg-proxy.php
+++ b/includes/pixels/google/class-gtg-proxy.php
@@ -828 +828 @@
+// FIX: esc_html( $body_content )   /* or esc_attr / wp_kses_post depending on context */
 die( $body_content );
```

### 🟢 SSRF — `includes/pixels/google/class-gtg-proxy.php:1283` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $body/$url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/class-gtg-proxy.php
+++ b/includes/pixels/google/class-gtg-proxy.php
@@ -1283 +1283 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($url, $args);
```

### 🟢 PATH_TRAVERSAL — `includes/pixels/google/pmw-gtg-proxy.php:1035` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $context/$message)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/pmw-gtg-proxy.php
+++ b/includes/pixels/google/pmw-gtg-proxy.php
@@ -1035 +1035 @@
+// FIX: sanitize_file_name( basename( $log_file ) ) + base-dir containment check
 @file_put_contents( $log_file, $log_entry, FILE_APPEND | LOCK_EX );
```

### 🟢 LFI — `includes/pixels/google/pmw-gtg-proxy.php:1447` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $body/$url)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/pmw-gtg-proxy.php
+++ b/includes/pixels/google/pmw-gtg-proxy.php
@@ -1447 +1447 @@
+// FIX: use an allowlist; validate_file($response) and restrict to a known base dir
 $response = @file_get_contents( $url, false, $context );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-ask-for-rating.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pmw_dismissed_notice_handler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_rating_notice_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/pixels/google/class-gtg-proxy.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/class-gtg-proxy.php
+++ b/includes/pixels/google/class-gtg-proxy.php
@@ -358 +358 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body    = 'POST' === $method ? file_get_contents('php://input') : '';
```

### ⚫ LFI — `includes/pixels/google/class-gtg-proxy.php:522` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/class-gtg-proxy.php
+++ b/includes/pixels/google/class-gtg-proxy.php
@@ -522 +522 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body   = file_get_contents('php://input');
```

### ⚫ LFI — `includes/pixels/google/pmw-gtg-proxy.php:571` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/pmw-gtg-proxy.php
+++ b/includes/pixels/google/pmw-gtg-proxy.php
@@ -571 +571 @@
+				// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 				$body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/pixels/google/pmw-gtg-proxy.php:656` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/pmw-gtg-proxy.php
+++ b/includes/pixels/google/pmw-gtg-proxy.php
@@ -656 +656 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body    = 'POST' === $method ? file_get_contents( 'php://input' ) : '';
```

### ⚫ LFI — `includes/pixels/google/pmw-gtg-proxy.php:749` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/pixels/google/pmw-gtg-proxy.php
+++ b/includes/pixels/google/pmw-gtg-proxy.php
@@ -749 +749 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body = file_get_contents( 'php://input' );
```

### ⚫ XSS — `includes/pixels/class-pixel-manager.php:974` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pixels/class-pixel-manager.php
+++ b/includes/pixels/class-pixel-manager.php
@@ -974 +974 @@
+        // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
         echo wp_json_encode( $data, $json_encode_options );
```

---

```
======================================
Round Summary

Target:          woocommerce-google-adwords-conversion-tracking-tag
Version:         1.63.0
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 6
Root Cause:      header( 'Content-Length: ' . strlen( $body ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
