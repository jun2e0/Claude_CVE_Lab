# Vulnerability Scan Report — `simple-page-access-restriction` v1.0.35

- Generated: 2026-08-10 04:19:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `899966df0fad346b46c8d8736f9a7c4d41e6db950066af02acbf5e0f286f31ce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/admin.php:223` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ps_simple_par_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/admin/admin.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/admin.php
+++ b/includes/admin/admin.php
@@ -180 +180 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post( SIMPLE_PAGE_ACCESS_RESTRICTION_SUBSCRIBE_URL, array(
```

---

```
======================================
Round Summary

Target:          simple-page-access-restriction
Version:         1.0.35
Finding:         broken_access_control via authed-ajax:ps_simple_par_review_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_ps_simple_par_review_notice -> dismiss_review_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
