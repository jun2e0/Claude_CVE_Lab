# Vulnerability Scan Report — `tiny-compress-images` v3.7.0

- Generated: 2026-07-31 02:15:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7549fdf69b65dea609fa67857a7a90369e4247db7993ea19196ba8bc8c20f826`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 SSRF — `src/class-tiny-plugin.php:431` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/src/class-tiny-plugin.php
+++ b/src/class-tiny-plugin.php
@@ -431 +431 @@
+			// FIX: wp_http_validate_url( $args ) + host allowlist before the request
 			wp_remote_post( getenv( 'WORDPRESS_HOST' ) . '/wp-admin/admin-ajax.php', $args );
```

---

```
======================================
Round Summary

Target:          tiny-compress-images
Version:         3.7.0
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_remote_post( getenv( 'WORDPRESS_HOST' ) . '/wp-admin/admin-ajax.php', $args )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
