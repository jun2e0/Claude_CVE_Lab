# Vulnerability Scan Report — `exclusive-addons-for-elementor` v2.8.1

- Generated: 2026-07-30 01:35:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f67659c220508537cca39986e0baced701211273b6791b4433eb439c70993915`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `base.php:107` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exad_facebook_feed_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax exad_facebook_feed_ajax() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/dashboard-settings.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exad_ajax_save_elements_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_elements_setting_function() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `base.php:429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/base.php
+++ b/base.php
@@ -429 +429 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_get( $url );
```

---

```
======================================
Round Summary

Target:          exclusive-addons-for-elementor
Version:         2.8.1
Finding:         broken_access_control via authed-ajax:exad_facebook_feed_action
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_exad_facebook_feed_action -> exad_facebook_feed_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
