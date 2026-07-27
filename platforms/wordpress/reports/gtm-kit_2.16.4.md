# Vulnerability Scan Report — `gtm-kit` v2.16.4

- Generated: 2026-07-27 01:41:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b3aa6929592069e6287664b5f8dd267ac13f641fa9c958d596f7fbb6b5e1b535`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

## Cross-verified false positives

### ⚫ LFI — `src/Admin/AdminAPI.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Admin/AdminAPI.php
+++ b/src/Admin/AdminAPI.php
@@ -100 +100 @@
+		// FIX: use an allowlist; validate_file($new_options) and restrict to a known base dir
 		$new_options = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `src/Admin/AdminAPI.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Admin/AdminAPI.php
+++ b/src/Admin/AdminAPI.php
@@ -112 +112 @@
+		// FIX: use an allowlist; validate_file($support_ticket) and restrict to a known base dir
 		$support_ticket = strtoupper( json_decode( file_get_contents( 'php://input' ), true ) );
```

### ⚫ LFI — `src/Admin/AdminAPI.php:270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Admin/AdminAPI.php
+++ b/src/Admin/AdminAPI.php
@@ -270 +270 @@
+		// FIX: use an allowlist; validate_file($input_raw) and restrict to a known base dir
 		$input_raw = file_get_contents( 'php://input' );
```

### ⚫ SSRF — `src/Admin/AdminAPI.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/src/Admin/AdminAPI.php
+++ b/src/Admin/AdminAPI.php
@@ -131 +131 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args );
```

---

```
======================================
Round Summary

Target:          gtm-kit
Version:         2.16.4
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
