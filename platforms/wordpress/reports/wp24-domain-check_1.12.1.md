# Vulnerability Scan Report — `wp24-domain-check` v1.12.1

- Generated: 2026-08-28 13:46:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0ce9075481ff3ee26b344dc716c4f60c2bb0e1cd97ebbc31cb29263ac995742d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 7 |

## Cross-verified false positives

### ⚫ SSRF — `assets/inc/class-domaincheck.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/inc/class-domaincheck.php
+++ b/assets/inc/class-domaincheck.php
@@ -328 +328 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( 'https://www.google.com/recaptcha/api/siteverify?secret=' . rawurlencode( $this->options['recaptcha']['secretKey'] ) . '&response=' . rawurlencode( $recaptcha ) );
```

### ⚫ SSRF — `assets/inc/class-domaincheck.php:353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/assets/inc/class-domaincheck.php
+++ b/assets/inc/class-domaincheck.php
@@ -353 +353 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://challenges.cloudflare.com/turnstile/v0/siteverify', array(
```

### ⚫ XSS — `includes/class-wp24-settings.php:1750` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp24-settings.php
+++ b/includes/class-wp24-settings.php
@@ -1750 +1750 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<form action="' . esc_url( $_SERVER['REQUEST_URI'] ) . '" method="post">';
```

### ⚫ XSS — `includes/class-wp24-settings.php:1872` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp24-settings.php
+++ b/includes/class-wp24-settings.php
@@ -1872 +1872 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<form action="' . esc_url( $_SERVER['REQUEST_URI'] ) . '" method="post">';
```

### ⚫ XSS — `includes/class-wp24-settings.php:1945` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp24-settings.php
+++ b/includes/class-wp24-settings.php
@@ -1945 +1945 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<form action="' . esc_url( $_SERVER['REQUEST_URI'] ) . '" method="post">';
```

### ⚫ XSS — `includes/class-wp24-settings.php:2009` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp24-settings.php
+++ b/includes/class-wp24-settings.php
@@ -2009 +2009 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<form action="' . esc_url( $_SERVER['REQUEST_URI'] ) . '" method="post">';
```

### ⚫ SSRF — `assets/inc/class-domaincheck.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: SLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from SLASHED-REQUEST in whois_query, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp24-domain-check
Version:         1.12.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 7
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
