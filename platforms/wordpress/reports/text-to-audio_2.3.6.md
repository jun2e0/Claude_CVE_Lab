# Vulnerability Scan Report — `text-to-audio` v2.3.6

- Generated: 2026-07-26 07:37:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `36b0162df1b7a42150e19ac9175cd9a5ae356f9e7b86faf0bcbceab6550aa3aa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/TTA_Notices.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tta_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/TTA_Notices.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tta_dismiss_milestone`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_milestone() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/TTA_Notices.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tta_track_notice_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_track_notice_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/atlasvoice/StepRail.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/atlasvoice/StepRail.php
+++ b/includes/atlasvoice/StepRail.php
@@ -151 +151 @@
+			// FIX: esc_html( $auto_open )   /* or esc_attr / wp_kses_post depending on context */
 			data-auto-open="<?php echo esc_attr( $auto_open ); ?>"
```

---

```
======================================
Round Summary

Target:          text-to-audio
Version:         2.3.6
Finding:         broken_access_control via authed-ajax:tta_dismiss_notice
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_tta_dismiss_notice -> ajax_dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
