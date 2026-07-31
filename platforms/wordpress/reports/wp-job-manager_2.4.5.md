# Vulnerability Scan Report — `wp-job-manager` v2.4.5

- Generated: 2026-07-31 02:16:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7cf7c5676c3fe56076027d4e52209c4bacf60a1c5c852e0bf07c7140832af569`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 8 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-wp-job-manager-recaptcha.php:192` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-job-manager-recaptcha.php
+++ b/includes/class-wp-job-manager-recaptcha.php
@@ -192 +192 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response            = wp_remote_get(
```

### 🟡 SSRF — `includes/class-wp-job-manager-recaptcha.php:218` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-job-manager-recaptcha.php
+++ b/includes/class-wp-job-manager-recaptcha.php
@@ -218 +218 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-stats-script.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:job_manager_log_stat`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_log_stat() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpjm_log_stat_'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ RCE — `includes/abstracts/abstract-wp-job-manager-form.php:613` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -613 +613 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### ⚫ RCE — `includes/abstracts/abstract-wp-job-manager-form.php:631` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -631 +631 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### ⚫ RCE — `includes/abstracts/abstract-wp-job-manager-form.php:670` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -670 +670 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### ⚫ RCE — `includes/abstracts/abstract-wp-job-manager-form.php:704` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -704 +704 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### ⚫ RCE — `includes/abstracts/abstract-wp-job-manager-form.php:722` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -722 +722 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### ⚫ RCE — `includes/abstracts/abstract-wp-job-manager-form.php:740` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -740 +740 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### ⚫ RCE — `includes/abstracts/abstract-wp-job-manager-form.php:561` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -561 +561 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitizer ) + allowlist
 			return call_user_func( $sanitizer, $value );
```

### ⚫ RCE — `includes/abstracts/abstract-wp-job-manager-form.php:791` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -791 +791 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

---

```
======================================
Round Summary

Target:          wp-job-manager
Version:         2.4.5
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 8
Root Cause:      $response            = wp_remote_get(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
