# Vulnerability Scan Report — `spamjam` v3.2.0

- Generated: 2026-09-17 13:27:33Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1f99d029ad9ed4eaab4eafa7dd20901b91f07e08f2cfcc966fc6c91bcc8b464a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/settings-api.php:263` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings-api.php
+++ b/includes/settings-api.php
@@ -263 +263 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	$updated = update_option( $key, $sanitized_value );
```

### 🟢 RCE — `includes/settings-schema.php:660` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $key/$value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/settings-schema.php
+++ b/includes/settings-schema.php
@@ -660 +660 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $setting['sanitize'] ) + allowlist
 return call_user_func( $setting['sanitize'], $value );
```

### 🟢 RCE — `includes/settings-schema.php:703` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $key)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/settings-schema.php
+++ b/includes/settings-schema.php
@@ -703 +703 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $setting['validate'] ) + allowlist
 return call_user_func( $setting['validate'], $value );
```

### ⚪ OPTIONS_WRITE — `includes/settings-api.php:301` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/settings-api.php
+++ b/includes/settings-api.php
@@ -301 +301 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $key, $sanitized_value );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/settings-api.php:263` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          spamjam
Version:         3.2.0
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $updated = update_option( $key, $sanitized_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
