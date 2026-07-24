# Vulnerability Scan Report — `wp-job-manager` v2.4.5

- Generated: 2026-07-24 12:27:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7cf7c5676c3fe56076027d4e52209c4bacf60a1c5c852e0bf07c7140832af569`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/abstracts/abstract-wp-job-manager-form.php:613` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -613 +613 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### 🟠 RCE — `includes/abstracts/abstract-wp-job-manager-form.php:631` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -631 +631 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### 🟠 RCE — `includes/abstracts/abstract-wp-job-manager-form.php:670` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -670 +670 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### 🟠 RCE — `includes/abstracts/abstract-wp-job-manager-form.php:704` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -704 +704 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### 🟠 RCE — `includes/abstracts/abstract-wp-job-manager-form.php:722` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -722 +722 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### 🟠 RCE — `includes/abstracts/abstract-wp-job-manager-form.php:740` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -740 +740 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['before_sanitize'] ) + allowlist
 			call_user_func( $field['before_sanitize'], $value );
```

### ⚪ RCE — `includes/abstracts/abstract-wp-job-manager-form.php:561` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wp-job-manager-form.php
+++ b/includes/abstracts/abstract-wp-job-manager-form.php
@@ -561 +561 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitizer ) + allowlist
 			return call_user_func( $sanitizer, $value );
```

### ⚪ RCE — `includes/abstracts/abstract-wp-job-manager-form.php:791` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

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
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      call_user_func( $field['before_sanitize'], $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
