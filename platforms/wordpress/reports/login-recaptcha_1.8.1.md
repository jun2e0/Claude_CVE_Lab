# Vulnerability Scan Report — `login-recaptcha` v1.8.1

- Generated: 2026-07-29 09:45:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d01342b4cc5bc2a112ddba3a97b6886c097044e54c2256c4924d2db7812c6f81`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `login-nocaptcha.php:293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/login-nocaptcha.php
+++ b/login-nocaptcha.php
@@ -293 +293 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_post('https://www.google.com/recaptcha/api/siteverify', array('body' => $payload) );
```

---

```
======================================
Round Summary

Target:          login-recaptcha
Version:         1.8.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
