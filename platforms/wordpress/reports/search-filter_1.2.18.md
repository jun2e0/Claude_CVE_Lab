# Vulnerability Scan Report — `search-filter` v1.2.18

- Generated: 2026-07-24 08:53:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `91243fef5782f47de5893745d9127a07ad5c927f5ab8c5106a736a0b481f8839`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `of-admin.php:175` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_search_filter_v3_coming_soon`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax search_filter_dismiss_notice_search_filter_v3() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `search-filter.php:827` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/search-filter.php
+++ b/search-filter.php
@@ -827 +827 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $_POST[ SF_FPRE . 'empty_search_url' ], home_url() ) )
 						wp_redirect( esc_url( sanitize_text_field( wp_unslash( $_POST[ SF_FPRE . 'empty_search_url' ] ) ) ) );
```

---

```
======================================
Round Summary

Target:          search-filter
Version:         1.2.18
Finding:         broken_access_control via authed-ajax:dismiss_search_filter_v3_coming_soon
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_dismiss_search_filter_v3_coming_soon -> search_filter_dismiss_notice_sea
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
