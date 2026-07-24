# Vulnerability Scan Report — `envira-gallery-lite` v1.13.0

- Generated: 2026-07-24 14:10:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5985f732f908c14c7c1fa77776c0b522626d29ced8741463876c72e11810a72c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/notifications.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:envira_notification_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/review.php:78` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:envira_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/addons.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/addons.php
+++ b/includes/admin/addons.php
@@ -257 +257 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ); ?>" class="button envira-button-dark"><?php esc_html_e( 'Refresh Addons', 'envira-gallery-lite' ); ?></a>
```

---

```
======================================
Round Summary

Target:          envira-gallery-lite
Version:         1.13.0
Finding:         broken_access_control via authed-ajax:envira_notification_dismiss
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_envira_notification_dismiss -> dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
