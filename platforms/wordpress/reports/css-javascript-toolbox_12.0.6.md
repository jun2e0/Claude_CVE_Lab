# Vulnerability Scan Report — `css-javascript-toolbox` v12.0.6

- Generated: 2026-07-22 09:36:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10fea30495387ea2029e0b64eb49de71fa28c6efbe862cf2f1d757ea2ad58495`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `controllers/block.php:197` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/controllers/block.php
+++ b/controllers/block.php
@@ -197 +197 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get($url);
```

### 🟡 SSRF — `controllers/templates-manager.php:122` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/templates-manager.php
+++ b/controllers/templates-manager.php
@@ -122 +122 @@
+// FIX: wp_http_validate_url( $externalResponse ) + host allowlist before the request
 $externalResponse = wp_remote_get($externalResourceURI);
```

---

```
======================================
Round Summary

Target:          css-javascript-toolbox
Version:         12.0.6
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_get($url);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
