# Vulnerability Scan Report — `wp-custom-body-class` v0.7.5

- Generated: 2026-08-06 05:10:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `04f5454666ec5fa1e81d4cf4da0a8255ceeb5caa7cda699582a36cf0e3165c87`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `core/classes/Processor.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/classes/Processor.php
+++ b/core/classes/Processor.php
@@ -120 +120 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $option_key, $new_option );
```

### ⚪ RCE — `core/classes/Processor.php:194` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/classes/Processor.php
+++ b/core/classes/Processor.php
@@ -194 +194 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $input[ $key ] ) + allowlist
 				$input[ $key ] = call_user_func( $callback, $input[ $key ], $field, $this );
```

### ⚪ RCE — `core/classes/Processor.php:306` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/classes/Processor.php
+++ b/core/classes/Processor.php
@@ -306 +306 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 			call_user_func( $callback, $input, $this );
```

### ⚪ RCE — `core/classes/Processor.php:335` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/classes/Processor.php
+++ b/core/classes/Processor.php
@@ -335 +335 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 			call_user_func( $callback, $input, $this );
```

### 🔶 PHP_OBJECT_INJECTION — `callbacks/save_settings.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=pixfields_settings, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-custom-body-class
Version:         0.7.5
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      update_option( $option_key, $new_option );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
