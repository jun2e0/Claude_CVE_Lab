# Vulnerability Scan Report — `reviews-feed` v2.9.0

- Generated: 2026-07-30 01:23:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `07ad125242cba685c3dc4df61bf4337b4b673897564f6401a7e0d4863a790e13`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `class/Common/Builder/SBR_Feed_Saver_Manager.php:304` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/Common/Builder/SBR_Feed_Saver_Manager.php
+++ b/class/Common/Builder/SBR_Feed_Saver_Manager.php
@@ -304 +304 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo sbr_json_encode(
```

### 🔵 LFI — `class/Common/Builder/SBR_Feed_Saver_Manager.php:731` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class/Common/Builder/SBR_Feed_Saver_Manager.php
+++ b/class/Common/Builder/SBR_Feed_Saver_Manager.php
@@ -731 +731 @@
+		// FIX: use an allowlist; validate_file($imported_settings) and restrict to a known base dir
 		$imported_settings = file_get_contents($_FILES['feedFile']['tmp_name']);
```

### 🔵 LFI — `class/Common/Builder/SBR_Feed_Saver_Manager.php:2356` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class/Common/Builder/SBR_Feed_Saver_Manager.php
+++ b/class/Common/Builder/SBR_Feed_Saver_Manager.php
@@ -2356 +2356 @@
+		// FIX: use an allowlist; validate_file($imported_file) and restrict to a known base dir
 		$imported_file = file_get_contents($_FILES['feedFile']['tmp_name']);
```

## Cross-verified false positives

### ⚫ XSS — `class/Common/Builder/SBR_Feed_Saver_Manager.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/Common/Builder/SBR_Feed_Saver_Manager.php
+++ b/class/Common/Builder/SBR_Feed_Saver_Manager.php
@@ -181 +181 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($return);
```

### ⚫ SSRF — `class/Common/Services/SBR_Upgrader.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/Common/Services/SBR_Upgrader.php
+++ b/class/Common/Services/SBR_Upgrader.php
@@ -147 +147 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, $remote_request_args);
```

---

```
======================================
Round Summary

Target:          reviews-feed
Version:         2.9.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      echo sbr_json_encode(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
