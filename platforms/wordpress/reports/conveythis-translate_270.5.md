# Vulnerability Scan Report — `conveythis-translate` v270.5

- Generated: 2026-07-26 13:38:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8f1602d2734d4d5bab69dc7fdc8603dcc4e988f29c43f0797e46e6ce9e183bcc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `app/class/ConveyThis.php:2458` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/app/class/ConveyThis.php
+++ b/app/class/ConveyThis.php
@@ -2458 +2458 @@
+                            // FIX: strip CR/LF and sanitize before header( $this )
                             header('Location: /' . $this->variables->language_code . $_SERVER["REQUEST_URI"], true, 302);
```

### 🟢 OPEN_REDIRECT — `app/class/ConveyThis.php:2402` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/app/class/ConveyThis.php
+++ b/app/class/ConveyThis.php
@@ -2402 +2402 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $location, home_url() ) )
 header("Location: " . $location);
```

### 🟢 HEADER_INJECTION — `app/class/ConveyThis.php:2402` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/app/class/ConveyThis.php
+++ b/app/class/ConveyThis.php
@@ -2402 +2402 @@
+// FIX: strip CR/LF and sanitize before header( $location )
 header("Location: " . $location);
```

### 🔵 SSRF — `app/class/ConveyThis.php:619` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/class/ConveyThis.php
+++ b/app/class/ConveyThis.php
@@ -619 +619 @@
+            // FIX: wp_http_validate_url( $res ) + host allowlist before the request
             $res = wp_remote_head($url, [
```

### ⚪ SSRF — `app/class/ConveyThis.php:5614` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/class/ConveyThis.php
+++ b/app/class/ConveyThis.php
@@ -5614 +5614 @@
+            // FIX: wp_http_validate_url( $url ) + host allowlist before the request
             wp_remote_get($url, [
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `app/class/ConveyThis.php:2458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/app/class/ConveyThis.php
+++ b/app/class/ConveyThis.php
@@ -2458 +2458 @@
+                            // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
                             header('Location: /' . $this->variables->language_code . $_SERVER["REQUEST_URI"], true, 302);
```

### ⚫ SSRF — `app/class/ConveyThis.php:6060` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/class/ConveyThis.php
+++ b/app/class/ConveyThis.php
@@ -6060 +6060 @@
+            // FIX: wp_http_validate_url( $response ) + host allowlist before the request
             $response = wp_remote_request($proxyApiURL . $url, $args);
```

### ⚫ SSRF — `app/class/ConveyThis.php:6071` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/class/ConveyThis.php
+++ b/app/class/ConveyThis.php
@@ -6071 +6071 @@
+            // FIX: wp_http_validate_url( $response ) + host allowlist before the request
             $response = wp_remote_request(CONVEYTHIS_API_URL . $url, $args);
```

### ⚫ XSS — `app/class/ConveyThis.php:5668` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/class/ConveyThis.php
+++ b/app/class/ConveyThis.php
@@ -5668 +5668 @@
+        // FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="notice ' . esc_attr($class) . ' is-dismissible"><p>' . esc_html($map[$key]) . '</p></div>';
```

---

```
======================================
Round Summary

Target:          conveythis-translate
Version:         270.5
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 4
Root Cause:      header('Location: /' . $this->variables->language_code . $_SERVER["REQUEST_URI"]
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
