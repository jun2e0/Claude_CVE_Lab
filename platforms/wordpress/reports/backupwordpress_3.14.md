# Vulnerability Scan Report — `backupwordpress` v3.14

- Generated: 2026-07-29 12:00:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `90bbbc9ab9c77a5932a47f3d07ef3955a4ed913ec668ca407eb8d59964351df3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 RCE — `backdrop/server.php:14` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/backdrop/server.php
+++ b/backdrop/server.php
@@ -14 +14 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 		$result = call_user_func_array( $data['callback'], $data['params'] );
```

### 🟡 XSS — `admin/schedule-form-excludes.php:303` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/schedule-form-excludes.php
+++ b/admin/schedule-form-excludes.php
@@ -303 +303 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

## Cross-verified false positives

### ⚫ XSS — `admin/schedule-form-excludes.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/schedule-form-excludes.php
+++ b/admin/schedule-form-excludes.php
@@ -139 +139 @@
+							// FIX: esc_html( $directory )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="<?php echo esc_url( add_query_arg( 'hmbkp_directory_browse', urlencode( substr( $directory, 0, strpos( $directory, $directory_basename ) ) . $directory_basename ) ) ); ?>">
```

### ⚫ XSS — `admin/schedule-form-excludes.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/schedule-form-excludes.php
+++ b/admin/schedule-form-excludes.php
@@ -146 +146 @@
+						// FIX: esc_html( $directory )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo esc_html( basename( $directory ) ); ?>
```

---

```
======================================
Round Summary

Target:          backupwordpress
Version:         3.14
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $result = call_user_func_array( $data['callback'], $data['params'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
