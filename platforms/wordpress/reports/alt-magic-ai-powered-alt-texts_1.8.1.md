# Vulnerability Scan Report — `alt-magic-ai-powered-alt-texts` v1.8.1

- Generated: 2026-07-25 06:29:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27f1ff32668a7af2ea34a0bf9ccfea4b437fd9b706c08ffb268d8a240c54c80a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ SSRF — `admin-settings-pages/altm-account-settings-page.php:695` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-settings-pages/altm-account-settings-page.php
+++ b/admin-settings-pages/altm-account-settings-page.php
@@ -695 +695 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(ALT_MAGIC_API_BASE_URL . '/verify-api-key', array(
```

### ⚫ DESERIALIZE — `common-functions/altm-image-renaming-handler.php:902` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/common-functions/altm-image-renaming-handler.php
+++ b/common-functions/altm-image-renaming-handler.php
@@ -902 +902 @@
+// FIX: json_decode($rename_history) OR unserialize($rename_history, ['allowed_classes' => false])
 $rename_history = maybe_unserialize($row->meta_value);
```

---

```
======================================
Round Summary

Target:          alt-magic-ai-powered-alt-texts
Version:         1.8.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
