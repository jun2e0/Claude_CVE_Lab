# Vulnerability Scan Report — `shapepress-dsgvo` v3.1.40

- Generated: 2026-08-03 04:22:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3ff107090320b24406d0b6bda12f9af7f340f318805e1f22f83d00f01518e0eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/class-sp-dsgvo-ajax-action.php:52` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-sp-dsgvo-ajax-action.php
+++ b/includes/class-sp-dsgvo-ajax-action.php
@@ -52 +52 @@
+    	        // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
     	        header('Location: '. $_SERVER['HTTP_REFERER']);
```

### 🟠 RCE — `includes/class-sp-dsgvo-ajax-action.php:185` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-sp-dsgvo-ajax-action.php
+++ b/includes/class-sp-dsgvo-ajax-action.php
@@ -185 +185 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 					$result = call_user_func($sanitizeMethod, $_REQUEST[$key]);
```

### 🟠 HEADER_INJECTION — `includes/class-sp-dsgvo-ajax-action.php:233` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-sp-dsgvo-ajax-action.php
+++ b/includes/class-sp-dsgvo-ajax-action.php
@@ -233 +233 @@
+			// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 			header('Location: '. $_SERVER['HTTP_REFERER']);
```

### 🟠 RCE — `includes/class-sp-dsgvo-integration.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-sp-dsgvo-integration.php
+++ b/includes/class-sp-dsgvo-integration.php
@@ -95 +95 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 					$result = call_user_func($sanitizeMethod, $_REQUEST[$key]);
```

### 🟠 HEADER_INJECTION — `includes/class-sp-dsgvo-integration.php:140` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-sp-dsgvo-integration.php
+++ b/includes/class-sp-dsgvo-integration.php
@@ -140 +140 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header('Location: '. $_SERVER['HTTP_REFERER']);
```

### 🟠 XSS — `public/shortcodes/subject-access-request/subject-access-request-action.php:9` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/public/shortcodes/subject-access-request/subject-access-request-action.php
+++ b/public/shortcodes/subject-access-request/subject-access-request-action.php
@@ -9 +9 @@
+        // FIX: esc_html( $_POST['website'] )   /* or esc_attr / wp_kses_post depending on context */
         if(!empty($_POST['website'])) die(); // anti spam honeypot
```

### 🟠 XSS — `public/shortcodes/super-unsubscribe/unsubscribe-form-action.php:21` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/public/shortcodes/super-unsubscribe/unsubscribe-form-action.php
+++ b/public/shortcodes/super-unsubscribe/unsubscribe-form-action.php
@@ -21 +21 @@
+        // FIX: esc_html( $_POST['website'] )   /* or esc_attr / wp_kses_post depending on context */
         if(!empty($_POST['website'])) die(); // anti spam honeypot
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/class-sp-dsgvo-ajax-action.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/class-sp-dsgvo-ajax-action.php
+++ b/includes/class-sp-dsgvo-ajax-action.php
@@ -52 +52 @@
+    	        // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
     	        header('Location: '. $_SERVER['HTTP_REFERER']);
```

### ⚫ OPEN_REDIRECT — `includes/class-sp-dsgvo-ajax-action.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/class-sp-dsgvo-ajax-action.php
+++ b/includes/class-sp-dsgvo-ajax-action.php
@@ -233 +233 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			header('Location: '. $_SERVER['HTTP_REFERER']);
```

### ⚫ OPEN_REDIRECT — `includes/class-sp-dsgvo-integration.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/class-sp-dsgvo-integration.php
+++ b/includes/class-sp-dsgvo-integration.php
@@ -140 +140 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		header('Location: '. $_SERVER['HTTP_REFERER']);
```

---

```
======================================
Round Summary

Target:          shapepress-dsgvo
Version:         3.1.40
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      header('Location: '. $_SERVER['HTTP_REFERER']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
