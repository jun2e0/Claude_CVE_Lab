# Vulnerability Scan Report — `wt-eu-withdrawal-button` v1.0.8

- Generated: 2026-07-25 10:05:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cce5a67da5d851b827f4c4b8d79035854677f3b1d0ae1089cc83ed06ecb34885`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/admin/class-wbte-ewb-uninstall-feedback.php:339` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wbte-ewb-uninstall-feedback.php
+++ b/includes/admin/class-wbte-ewb-uninstall-feedback.php
@@ -339 +339 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

## Cross-verified false positives

### ⚫ LFI — `includes/api/class-wbte-ewb-rest-lookups.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/api/class-wbte-ewb-rest-lookups.php
+++ b/includes/api/class-wbte-ewb-rest-lookups.php
@@ -111 +111 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = sanitize_text_field( (string) $request->get_param( 'include' ) );
```

---

```
======================================
Round Summary

Target:          wt-eu-withdrawal-button
Version:         1.0.8
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
