# Vulnerability Scan Report — `swipe-slider` v0.23

- Generated: 2026-08-03 07:52:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `61a7bdcbc9b17b6b1e57dc44d6a9c49db6f5858ce4a979dfd20814f5101ae4e7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/DesignLibrary/DesignLibrary.php:43` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/DesignLibrary/DesignLibrary.php
+++ b/includes/DesignLibrary/DesignLibrary.php
@@ -43 +43 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $this->url . "/wp-json/wp/v1/templates/blocks/?plugin=swipe-slider&block=swipe-slider&category=$category&start=$start&end=$pageNumber&search=$search" );
```

---

```
======================================
Round Summary

Target:          swipe-slider
Version:         0.23
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_get( $this->url . "/wp-json/wp/v1/templates/blocks/?plugin
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
