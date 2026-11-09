# Vulnerability Scan Report — `ws-form` v1.12.19

- Generated: 2026-11-09 10:47:33Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ac208e0e92ee4aa5bb0191112b52eda7fc6e8c2b7dbcf6606e2aa0a1ff484a28`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 16 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/class-ws-form-common.php:5729` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $file/$meta_value)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-ws-form-common.php
+++ b/includes/class-ws-form-common.php
@@ -5729 +5729 @@
+			// FIX: use an allowlist; validate_file($file_string) and restrict to a known base dir
 			$file_string = isset($file['string']) ? $file['string'] : WS_Form_File::file_get_contents($file_tmp_name);
```

### ⚪ HEADER_INJECTION — `includes/class-ws-form-common.php:6732` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-ws-form-common.php
+++ b/includes/class-ws-form-common.php
@@ -6732 +6732 @@
+			// FIX: strip CR/LF and sanitize before header( $cookie_name )
 			header(sprintf('Set-Cookie: %s=%s;%s path=/; SameSite=Strict; Secure', $cookie_name, $cookie_value, $cookie_expires));
```

## Cross-verified false positives

### ⚫ LFI — `includes/class-ws-form-common.php:496` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-ws-form-common.php
+++ b/includes/class-ws-form-common.php
@@ -496 +496 @@
-					parse_str(file_get_contents('php://input'), $post_vars); 
+					// FIX: use an allowlist; validate_file($post_vars) and restrict to a known base dir
+					parse_str(file_get_contents('php://input'), $post_vars);
```

### ⚫ LFI — `includes/class-ws-form-common.php:615` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ws-form-common.php
+++ b/includes/class-ws-form-common.php
@@ -615 +615 @@
+					// FIX: use an allowlist; validate_file($post_vars) and restrict to a known base dir
 					parse_str(file_get_contents('php://input'), $post_vars); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Required for reading raw POST data from php://input stream
```

---

```
======================================
Round Summary

Target:          ws-form
Version:         1.12.19
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $file_string = isset($file['string']) ? $file['string'] : WS_Form_File::file_get
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
