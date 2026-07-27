# Vulnerability Scan Report — `appmysite` v3.15.3

- Generated: 2026-07-27 11:25:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f5283c840336fe7e8d55bd958c227933d6844ac61b3e3718e01ad212e19fde4d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/ams-plugin-deactivation-survey.php:152` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ams-plugin-deactivation-survey.php
+++ b/includes/ams-plugin-deactivation-survey.php
@@ -152 +152 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response    = wp_remote_post(
```

### ⚪ LFI — `includes/class-ams-rest-routes.php:834` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-ams-rest-routes.php
+++ b/includes/class-ams-rest-routes.php
@@ -834 +834 @@
+			// FIX: use an allowlist; validate_file($parameters) and restrict to a known base dir
 			$parameters = array( 'include' => $product_ids );
```

---

```
======================================
Round Summary

Target:          appmysite
Version:         3.15.3
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $response    = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
