# Vulnerability Scan Report — `broken-link-checker` v2.4.8

- Generated: 2026-07-23 01:36:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ffba2f3a021d78b00a97cb23449800d547090f9caf3fe0d5d3000fa159404cf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🔵 RCE — `legacy/includes/screen-options/screen-options.php:205` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/legacy/includes/screen-options/screen-options.php
+++ b/legacy/includes/screen-options/screen-options.php
@@ -205 +205 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $panel['save_callback'] ) + allowlist
 				call_user_func( $panel['save_callback'], $_POST );
```

### ⚪ XSS — `legacy/core/core.php:1973` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/legacy/core/core.php
+++ b/legacy/core/core.php
@@ -1973 +1973 @@
+                // FIX: esc_html( $filter_id )   /* or esc_attr / wp_kses_post depending on context */
                 var blc_current_filter = '<?php echo $filter_id; ?>';
```

## Cross-verified false positives

### ⚫ LFI — `app/broken-links-actions/class-router.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/broken-links-actions/class-router.php
+++ b/app/broken-links-actions/class-router.php
@@ -73 +73 @@
+		// FIX: use an allowlist; validate_file($input_json) and restrict to a known base dir
 		$input_json     = file_get_contents( 'php://input' );
```

### ⚫ LFI — `app/hub-endpoints/set-data/class-controller.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/hub-endpoints/set-data/class-controller.php
+++ b/app/hub-endpoints/set-data/class-controller.php
@@ -42 +42 @@
+		// FIX: use an allowlist; validate_file($input_json) and restrict to a known base dir
 		$input_json = file_get_contents( 'php://input' );
```

### ⚫ LFI — `core/external/hub-connector/inc/class-remote.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/core/external/hub-connector/inc/class-remote.php
+++ b/core/external/hub-connector/inc/class-remote.php
@@ -83 +83 @@
+		// FIX: use an allowlist; validate_file($raw_json) and restrict to a known base dir
 		$raw_json = file_get_contents( 'php://input' );
```

### ⚫ XSS — `legacy/core/core.php:3493` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy/core/core.php
+++ b/legacy/core/core.php
@@ -3493 +3493 @@
+					// FIX: esc_html( $_POST['link_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					printf( __( "Oops, I can't find the link %d", 'broken-link-checker' ), intval( $_POST['link_id'] ) );
```

### ⚫ XSS — `legacy/core/core.php:3540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy/core/core.php
+++ b/legacy/core/core.php
@@ -3540 +3540 @@
+					// FIX: esc_html( $_POST['link_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					printf( __( "Oops, I can't find the link %d", 'broken-link-checker' ), intval( $_POST['link_id'] ) );
```

### ⚫ XSS — `legacy/includes/admin/table-printer.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy/includes/admin/table-printer.php
+++ b/legacy/includes/admin/table-printer.php
@@ -190 +190 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					href="<?php echo esc_url( add_query_arg( 'compact', '1', $_SERVER['REQUEST_URI'] ) ); ?>"
```

### ⚫ XSS — `legacy/includes/admin/table-printer.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy/includes/admin/table-printer.php
+++ b/legacy/includes/admin/table-printer.php
@@ -195 +195 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					href="<?php echo esc_url( add_query_arg( 'compact', '0', $_SERVER['REQUEST_URI'] ) ); ?>"
```

---

```
======================================
Round Summary

Target:          broken-link-checker
Version:         2.4.8
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 7
Root Cause:      call_user_func( $panel['save_callback'], $_POST );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
