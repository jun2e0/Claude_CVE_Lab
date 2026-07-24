# Vulnerability Scan Report — `media-library-organizer` v2.1.2

- Generated: 2026-07-24 08:09:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a1d717b6581c6beb4733b901d2426caada32ecc6c334e7d9c744223f96fad251`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/global/class-media-library-organizer-ajax.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:media_library_organizer_categorize_attachments`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax categorize_attachments() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `_modules/dashboard/class-wpzincdashboardwidget.php:890` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_modules/dashboard/class-wpzincdashboardwidget.php
+++ b/_modules/dashboard/class-wpzincdashboardwidget.php
@@ -890 +890 @@
+					// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 					$handle = fopen( sanitize_text_field( sanitize_text_field( wp_unslash( $_FILES['import']['tmp_name'] ) ) ), 'r' );
```

---

```
======================================
Round Summary

Target:          media-library-organizer
Version:         2.1.2
Finding:         broken_access_control via authed-ajax:media_library_organizer_categorize_attachments
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_media_library_organizer_categorize_attachments -> categorize_attachments
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
