# Vulnerability Scan Report — `b-testimonials-block` v1.0.5

- Generated: 2026-09-17 12:37:08Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b36ef7c20cc3d2884a9b9cdb21bf9ad43563f8bceb10561d98d0370264e377dd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/admin-import-export.php:152` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/admin-import-export.php
+++ b/includes/admin-import-export.php
@@ -152 +152 @@
+		// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 		$handle = fopen( $file['tmp_name'], 'r' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- an uploaded temp file, read line by line rather than held in memory.
```

### 🟡 SSRF — `includes/admin-facebook-connect.php:366` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin-facebook-connect.php
+++ b/includes/admin-facebook-connect.php
@@ -366 +366 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

---

```
======================================
Round Summary

Target:          b-testimonials-block
Version:         1.0.5
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $handle = fopen( $file['tmp_name'], 'r' ); // phpcs:ignore WordPress.WP.Alternat
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
