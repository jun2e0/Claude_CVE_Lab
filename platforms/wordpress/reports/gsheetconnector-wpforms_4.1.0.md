# Vulnerability Scan Report — `gsheetconnector-wpforms` v4.1.0

- Generated: 2026-07-26 08:20:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a9ec628bfefb2429a66a635de93351c3685b7277d728d1e2452deedbd5c767fe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 7 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpform-adds.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpform_gs_set_auth_expired_adds_interval`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpform_gs_set_auth_expired_adds_interval() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpform-adds.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpform_gs_close_auth_expired_adds_interval`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpform_gs_close_auth_expired_adds_interval() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpforms-integration.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gscwpf_verify_integration`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gscwpf_verify_integration() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpforms-integration.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deactivate_wpformgsc_integation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax deactivate_wpformgsc_integation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpforms-integration.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gscwpff_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gscwpff_dismiss_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpforms-integration.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gscwpff_snooze_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gscwpff_snooze_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpforms-integration.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gscwpff_save_uninstall_settings_ajax_free`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gscwpff_wpforms_uninstall_settings_free() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-gsc-wpforms-error-logs.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-wpforms-error-logs.php
+++ b/includes/class-gsc-wpforms-error-logs.php
@@ -233 +233 @@
+                                            // FIX: esc_html( $format )   /* or esc_attr / wp_kses_post depending on context */
                                             echo esc_html(mysql2date($format, $log['created_at'], false));
```

### ⚫ XSS — `includes/class-gsc-wpforms-error-logs.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-wpforms-error-logs.php
+++ b/includes/class-gsc-wpforms-error-logs.php
@@ -235 +235 @@
+                                        // FIX: esc_html( $log['error_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <td><?php echo esc_html($log['error_id']); ?></td>
```

### ⚫ XSS — `includes/class-gsc-wpforms-error-logs.php:237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-wpforms-error-logs.php
+++ b/includes/class-gsc-wpforms-error-logs.php
@@ -237 +237 @@
+                                            // FIX: esc_html( $log['code'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <span class="sb-error-code" data-code="<?php echo esc_attr($log['code']); ?>">
```

### ⚫ XSS — `includes/class-gsc-wpforms-error-logs.php:238` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-wpforms-error-logs.php
+++ b/includes/class-gsc-wpforms-error-logs.php
@@ -238 +238 @@
+                                                // FIX: esc_html( $log['code'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 <?php echo esc_html($log['code']); ?>
```

### ⚫ XSS — `includes/class-gsc-wpforms-error-logs.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-wpforms-error-logs.php
+++ b/includes/class-gsc-wpforms-error-logs.php
@@ -241 +241 @@
+                                        // FIX: esc_html( $log['message'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <td><?php echo esc_html($log['message']); ?></td>
```

### ⚫ XSS — `includes/class-gsc-wpforms-error-logs.php:276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-wpforms-error-logs.php
+++ b/includes/class-gsc-wpforms-error-logs.php
@@ -276 +276 @@
+                                                // FIX: esc_html( $log['details'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 <?php echo esc_html($log['details']); ?>
```

---

```
======================================
Round Summary

Target:          gsheetconnector-wpforms
Version:         4.1.0
Finding:         broken_access_control via authed-ajax:wpform_gs_set_auth_expired_adds_interval
Status:          authz_review
Candidates:      7  FalsePositives(x-verified): 6
Root Cause:      wp_ajax_wpform_gs_set_auth_expired_adds_interval -> wpform_gs_set_auth_expired_a
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
