# Vulnerability Scan Report — `safelayout-cute-preloader` v2.2.5

- Generated: 2026-07-28 00:54:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fab6e19f4e407693230015318412e59dcd7c83e285eb6484f2058b63cc26ef17`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-safelayout-preloader-admin.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:preloader_meta_box_set`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_preloader_meta_box_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-safelayout-preloader-admin.php:170` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:slpl_preloader_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax preloader_upgrade_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-safelayout-preloader-admin.php:174` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:slpl_preloader_rate_reminder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax preloader_rate_reminder_ajax_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `inc/class-safelayout-preloader-admin.php:351` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-safelayout-preloader-admin.php
+++ b/inc/class-safelayout-preloader-admin.php
@@ -351 +351 @@
+// FIX: wp_http_validate_url( $ret ) + host allowlist before the request
 $ret = wp_remote_post( $apiUrl, $arg );
```

---

```
======================================
Round Summary

Target:          safelayout-cute-preloader
Version:         2.2.5
Finding:         broken_access_control via authed-ajax:preloader_meta_box_set
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_preloader_meta_box_set -> add_preloader_meta_box_ajax_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
