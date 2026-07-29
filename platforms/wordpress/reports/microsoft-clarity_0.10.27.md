# Vulnerability Scan Report — `microsoft-clarity` v0.10.27

- Generated: 2026-07-29 10:11:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ab2e0d3fc33e3487dd37feb797e93bc903bb71873784044dcdee4be93d95ad04`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `clarity-page.php:129` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/clarity-page.php
+++ b/clarity-page.php
@@ -129 +129 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $fetch_url, array(
```

### 🟡 SSRF — `clarity-page.php:223` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/clarity-page.php
+++ b/clarity-page.php
@@ -223 +223 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $fetch_url, array(
```

### 🟡 SSRF — `includes/brandagent-endpoint.php:125` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/brandagent-endpoint.php
+++ b/includes/brandagent-endpoint.php
@@ -125 +125 @@
+// FIX: wp_http_validate_url( $config_response ) + host allowlist before the request
 $config_response = wp_remote_get(
```

### 🟡 XSS — `includes/brandagent-endpoint.php:144` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/brandagent-endpoint.php
+++ b/includes/brandagent-endpoint.php
@@ -144 +144 @@
+// FIX: esc_html( $config_body )   /* or esc_attr / wp_kses_post depending on context */
 echo $config_body;
```

### 🟡 SSRF — `includes/brandagent-endpoint.php:230` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/brandagent-endpoint.php
+++ b/includes/brandagent-endpoint.php
@@ -230 +230 @@
+// FIX: wp_http_validate_url( $init_response ) + host allowlist before the request
 $init_response = wp_remote_get(
```

### 🟡 XSS — `includes/brandagent-endpoint.php:252` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/brandagent-endpoint.php
+++ b/includes/brandagent-endpoint.php
@@ -252 +252 @@
+// FIX: esc_html( $init_body )   /* or esc_attr / wp_kses_post depending on context */
 echo $init_body;
```

## Cross-verified false positives

### ⚫ LFI — `includes/brandagent-endpoint.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/brandagent-endpoint.php
+++ b/includes/brandagent-endpoint.php
@@ -303 +303 @@
+            // FIX: use an allowlist; validate_file($hmac_payload) and restrict to a known base dir
             $hmac_payload = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/brandagent-endpoint.php:407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/brandagent-endpoint.php
+++ b/includes/brandagent-endpoint.php
@@ -407 +407 @@
+        // FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
         $raw_body = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          microsoft-clarity
Version:         0.10.27
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      $response = wp_remote_post( $fetch_url, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
