# Vulnerability Scan Report — `envira-gallery-lite` v1.14.0

- Generated: 2026-07-30 05:28:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1bbd3a3bc611ae7f3d8331cbec29dd21bfc3553e6bd279c03300e300ec0fe081`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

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

### ⚫ XSS — `includes/admin/ajax.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/ajax.php
+++ b/includes/admin/ajax.php
@@ -329 +329 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( [ 'success' => $html ] );
```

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
Version:         1.14.0
Finding:         broken_access_control via authed-ajax:envira_notification_dismiss
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_envira_notification_dismiss -> dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
