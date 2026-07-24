# Vulnerability Scan Report — `youtube-embed-plus` v14.2.6

- Generated: 2026-07-24 14:12:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1f63c32d4eb8a4aa7f17880c7aed0c5e895c0c86a1446429bff690757909dac2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `youtube.php:2267` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $options)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/youtube.php
+++ b/youtube.php
@@ -2267 +2267 @@
+// FIX: wp_http_validate_url( $apiResult ) + host allowlist before the request
 $apiResult = wp_remote_get($apiEndpoint, array('timeout' => self::$curltimeout, 'headers' => array('referer' => site_url())));
```

### 🟢 XSS — `youtube.php:2280` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $options)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/youtube.php
+++ b/youtube.php
@@ -2280 +2280 @@
+// FIX: esc_html( $redactedEndpoint )   /* or esc_attr / wp_kses_post depending on context */
 'THIS IS DEBUG MODE OUTPUT. UNCHECK THE OPTION IN THE SETTINGS PAGE ONCE YOU ARE DONE DEBUGGING TO PUT THINGS BACK TO NORMAL.' . "\n\n" . $redactedEndpoint . "\n\n" . print_r($apiResult, true) . "\n\nActive Plugins\n\n" . print_r($active_plugins, true) . '</pre>';
```

### 🔵 HEADER_INJECTION — `youtube.php:610` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/youtube.php
+++ b/youtube.php
@@ -610 +610 @@
+            // FIX: strip CR/LF and sanitize before header( $_SERVER["HTTP_REFERER"] )
             header("Location: " . $_SERVER["HTTP_REFERER"]);
```

### 🔵 HEADER_INJECTION — `youtube.php:652` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/youtube.php
+++ b/youtube.php
@@ -652 +652 @@
+            // FIX: strip CR/LF and sanitize before header( $_SERVER["HTTP_REFERER"] )
             header("Location: " . $_SERVER["HTTP_REFERER"]);
```

### 🔵 HEADER_INJECTION — `youtube.php:1779` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/youtube.php
+++ b/youtube.php
@@ -1779 +1779 @@
+            // FIX: strip CR/LF and sanitize before header( $_SERVER["HTTP_REFERER"] )
             header("Location: " . $_SERVER["HTTP_REFERER"]);
```

### 🔵 XSS — `youtube.php:2470` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/youtube.php
+++ b/youtube.php
@@ -2470 +2470 @@
+            // FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
             echo self::get_gallery_page($options)->html;
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `youtube.php:610` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/youtube.php
+++ b/youtube.php
@@ -610 +610 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             header("Location: " . $_SERVER["HTTP_REFERER"]);
```

### ⚫ OPEN_REDIRECT — `youtube.php:652` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/youtube.php
+++ b/youtube.php
@@ -652 +652 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             header("Location: " . $_SERVER["HTTP_REFERER"]);
```

### ⚫ OPEN_REDIRECT — `youtube.php:1779` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/youtube.php
+++ b/youtube.php
@@ -1779 +1779 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             header("Location: " . $_SERVER["HTTP_REFERER"]);
```

---

```
======================================
Round Summary

Target:          youtube-embed-plus
Version:         14.2.6
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 3
Root Cause:      $apiResult = wp_remote_get($apiEndpoint, array('timeout' => self::$curltimeout, 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
