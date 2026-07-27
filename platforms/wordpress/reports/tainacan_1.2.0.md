# Vulnerability Scan Report — `tainacan` v1.2.0

- Generated: 2026-07-27 11:13:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `672838dd5663f078eacf9400e1eb6a4b4e885bca3a98a83829f11e1e88fed5ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `classes/class-tainacan-private-files.php:279` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/class-tainacan-private-files.php
+++ b/classes/class-tainacan-private-files.php
@@ -279 +279 @@
+// FIX: strip CR/LF and sanitize before header( $mime_type )
 header("Content-type: " . $mime_type);
```

### 🟢 LFI — `classes/class-tainacan-private-files.php:289` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/classes/class-tainacan-private-files.php
+++ b/classes/class-tainacan-private-files.php
@@ -289 +289 @@
+// FIX: use an allowlist; validate_file($existing_file) and restrict to a known base dir
 \readfile($existing_file);
```

## Cross-verified false positives

### ⚫ LFI — `classes/tainacan-utils.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/tainacan-utils.php
+++ b/classes/tainacan-utils.php
@@ -15 +15 @@
+	// FIX: use an allowlist; validate_file($postdata) and restrict to a known base dir
 	$postdata = file_get_contents("php://input");
```

### ⚫ SSRF — `classes/api/endpoints/class-tainacan-rest-items-controller.php:1592` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/api/endpoints/class-tainacan-rest-items-controller.php
+++ b/classes/api/endpoints/class-tainacan-rest-items-controller.php
@@ -1592 +1592 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $api_url );
```

---

```
======================================
Round Summary

Target:          tainacan
Version:         1.2.0
Finding:         header_injection via header
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      header("Content-type: " . $mime_type);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
