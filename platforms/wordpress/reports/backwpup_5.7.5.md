# Vulnerability Scan Report — `backwpup` v5.7.5

- Generated: 2026-07-31 04:06:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `670a7ac6f5bd12acb38a42fc3f47ac65bb44891165e4fa060f37abdd68cc9b70`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `src/Admin/Frontend/Subscriber.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Frontend/Subscriber.php
+++ b/src/Admin/Frontend/Subscriber.php
@@ -141 +141 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_GET['bwu_redirect'], home_url() ) )
 			wp_redirect( sanitize_url( wp_unslash( $_GET['bwu_redirect'] ) ) ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
```

---

```
======================================
Round Summary

Target:          backwpup
Version:         5.7.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
