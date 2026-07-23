# Vulnerability Scan Report — `facebook-pagelike-widget` v7.0.2

- Generated: 2026-07-23 09:12:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3fe6d36f8cee8f8aea4ad0e1e2f864885cb0fd7e0c71bd731b9ba8dee8c5eb4a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `app/Core/buttonizer/wp-php-core/src/Utils/ApiRequest.php:152` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $path)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/app/Core/buttonizer/wp-php-core/src/Utils/ApiRequest.php
+++ b/app/Core/buttonizer/wp-php-core/src/Utils/ApiRequest.php
@@ -152 +152 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(PluginConfig::apiUri() . ($withAuthorization ? '/external' : '') . $path, $args);
```

---

```
======================================
Round Summary

Target:          facebook-pagelike-widget
Version:         7.0.2
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post(PluginConfig::apiUri() . ($withAuthorization ? '/exte
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
