# Vulnerability Scan Report — `awesome-contact-form7-for-elementor` v3.2

- Generated: 2026-08-06 07:49:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6631cdd251780089a7442762500889802e8605857ffa358ca405c56bb01eb6dc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/aep-notice/admin-notice.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aep_ac7_never_show`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax aep_ac7_never_show() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin-notice/ca-framework/notice.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_notice_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_notice_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `includes/admin-notice/ca-framework/notice.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-notice/ca-framework/notice.php
+++ b/includes/admin-notice/ca-framework/notice.php
@@ -231 +231 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( sanitize_key( $fonded_notc_id ) .'_notice_close_date', current_time( 'timestamp' ) );
```

---

```
======================================
Round Summary

Target:          awesome-contact-form7-for-elementor
Version:         3.2
Finding:         broken_access_control via authed-ajax:aep_ac7_never_show
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_aep_ac7_never_show -> aep_ac7_never_show()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
