# Vulnerability Scan Report — `cliengo` v3.0.5

- Generated: 2026-07-29 07:23:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c1fbb56793ca746d499b775706a5ef3dfb954f209355704dab3f99e53e0e0ea9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/class-cliengo-form.php:226` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-cliengo-form.php
+++ b/admin/class-cliengo-form.php
@@ -226 +226 @@
+// FIX: wp_http_validate_url( $api_response ) + host allowlist before the request
 $api_response = wp_remote_request("$api_host/1.0/wordpress/login", array(
```

### 🟡 SSRF — `admin/class-cliengo-form.php:357` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-cliengo-form.php
+++ b/admin/class-cliengo-form.php
@@ -357 +357 @@
+// FIX: wp_http_validate_url( $api_response ) + host allowlist before the request
 $api_response = wp_remote_request("$api_host/1.0/wordpress/signup", array(
```

## Cross-verified false positives

### ⚫ XSS — `admin/class-cliengo-form.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-cliengo-form.php
+++ b/admin/class-cliengo-form.php
@@ -204 +204 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($response);
```

### ⚫ XSS — `admin/class-cliengo-form.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-cliengo-form.php
+++ b/admin/class-cliengo-form.php
@@ -240 +240 @@
+// FIX: esc_html( $api_response['body'] )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($api_response['body']);
```

### ⚫ XSS — `admin/class-cliengo-form.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-cliengo-form.php
+++ b/admin/class-cliengo-form.php
@@ -370 +370 @@
+// FIX: esc_html( $api_response['body'] )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($api_response['body']);
```

---

```
======================================
Round Summary

Target:          cliengo
Version:         3.0.5
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      $api_response = wp_remote_request("$api_host/1.0/wordpress/login", array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
