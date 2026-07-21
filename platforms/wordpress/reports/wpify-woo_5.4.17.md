# Vulnerability Scan Report — `wpify-woo` v5.4.17

- Generated: 2026-07-20 15:35:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4ea693c2956c11ebd0d5343d3ee2adc21d6e82957a95cc97abf5b5f9524f1d75`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `src/Modules/IcDic/BlockSupport.php:175` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Modules/IcDic/BlockSupport.php
+++ b/src/Modules/IcDic/BlockSupport.php
@@ -175 +175 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		$input = file_get_contents( 'php://input' );
```

## Cross-verified false positives

### ⚫ SSRF — `src/Admin/Settings.php:317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Settings.php
+++ b/src/Admin/Settings.php
@@ -317 +317 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response      = wp_remote_post( $api_url, $args );
```

---

```
======================================
Round Summary

Target:          wpify-woo
Version:         5.4.17
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $input = file_get_contents( 'php://input' );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
