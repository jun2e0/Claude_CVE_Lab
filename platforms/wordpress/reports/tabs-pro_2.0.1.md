# Vulnerability Scan Report — `tabs-pro` v2.0.1

- Generated: 2026-08-21 00:44:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ca8e4093446a99fc7b9a3222a0aa0ea8778c073b36fd40385da101625ede9646`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 5 |

## Findings (candidates / confirmed)

### 🟡 XSS — `metabox/classes.fields.php:575` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/metabox/classes.fields.php
+++ b/metabox/classes.fields.php
@@ -575 +575 @@
+// FIX: esc_html( $image )   /* or esc_attr / wp_kses_post depending on context */
 echo reset( $image );
```

### ⚪ RCE — `metabox/classes.fields.php:54` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/metabox/classes.fields.php
+++ b/metabox/classes.fields.php
@@ -54 +54 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 			$this->values = call_user_func( $args['values_callback'], get_the_id() );
```

### ⚪ RCE — `metabox/classes.fields.php:923` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/metabox/classes.fields.php
+++ b/metabox/classes.fields.php
@@ -923 +923 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 		call_user_func_array( array( 'parent', '__construct' ), $args );
```

### ⚪ RCE — `metabox/classes.fields.php:1035` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/metabox/classes.fields.php
+++ b/metabox/classes.fields.php
@@ -1035 +1035 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 		call_user_func_array( array( 'parent', '__construct' ), $args );
```

### ⚪ RCE — `metabox/classes.fields.php:1077` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/metabox/classes.fields.php
+++ b/metabox/classes.fields.php
@@ -1077 +1077 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 		call_user_func_array( array( 'parent', '__construct' ), $args );
```

### ⚪ RCE — `metabox/classes.fields.php:1278` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/metabox/classes.fields.php
+++ b/metabox/classes.fields.php
@@ -1278 +1278 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 		call_user_func_array( array( 'parent', '__construct' ), $args );
```

---

```
======================================
Round Summary

Target:          tabs-pro
Version:         2.0.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      echo reset( $image );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
