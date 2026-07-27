# Vulnerability Scan Report — `wp-ultimate-review` v2.4.0

- Generated: 2026-07-27 06:44:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7fa26ecd00c128d0aead9556bbed8cf2b08e05fc41b0cb3a1aae161a6c45647b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `app/updater/pro-plugin-updater.php:344` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/updater/pro-plugin-updater.php
+++ b/app/updater/pro-plugin-updater.php
@@ -344 +344 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post($this->endpoint, ['timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params]);
```

### 🟡 DESERIALIZE — `app/updater/pro-plugin-updater.php:351` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/updater/pro-plugin-updater.php
+++ b/app/updater/pro-plugin-updater.php
@@ -351 +351 @@
+// FIX: json_decode($request) OR unserialize($request, ['allowed_classes' => false])
 $request->sections = $this->object_to_array( maybe_unserialize( $request->sections ?? [] ) );
```

---

```
======================================
Round Summary

Target:          wp-ultimate-review
Version:         2.4.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $request    = wp_remote_post($this->endpoint, ['timeout' => 15, 'sslverify' => $
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
