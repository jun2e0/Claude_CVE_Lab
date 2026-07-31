# Vulnerability Scan Report — `shortpixel-image-optimiser` v6.5.5

- Generated: 2026-07-31 11:50:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `18456d2524a9000a8c43b6e4807279b7101e7e4e118e369e32aa1e58117aff21`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ SSRF — `class/Controller/View/SettingsViewController.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/Controller/View/SettingsViewController.php
+++ b/class/Controller/View/SettingsViewController.php
@@ -171 +171 @@
+// FIX: wp_http_validate_url( $newKeyResponse ) + host allowlist before the request
 $newKeyResponse = wp_remote_post("https://shortpixel.com/free-sign-up-plugin", $params);
```

---

```
======================================
Round Summary

Target:          shortpixel-image-optimiser
Version:         6.5.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
