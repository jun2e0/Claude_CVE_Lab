# Vulnerability Scan Report — `gsheetconnector-gravity-forms` v1.4.3

- Generated: 2026-07-29 03:58:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5d361b06d9df459a2fdc912b399e960b8e7c6747e25e16d21f417c160cbec9ad`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 7 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gravityform-gs-service.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:verify_code_integation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax verify_code_integation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gravityform-gs-service.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deactivate_gs_code_integation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax deactivate_gs_code_integation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gravityform-gs-service.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gscgff_save_uninstall_settings_ajax_free`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gscgff_save_uninstall_settings_ajax_free() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gravityform-gs-service.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gscgff_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gscgff_dismiss_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gravityform-gs-service.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gscgff_snooze_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gscgff_snooze_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gravityforms-adds.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gravityforms_gs_set_auth_expired_adds_interval`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gravityforms_gs_set_auth_expired_adds_interval() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gravityforms-adds.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gravityforms_gs_close_auth_expired_adds_interval`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gravityforms_gs_close_auth_expired_adds_interval() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-gsc-error-logs.php:305` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-error-logs.php
+++ b/includes/class-gsc-error-logs.php
@@ -305 +305 @@
+                                            // FIX: esc_html( $format )   /* or esc_attr / wp_kses_post depending on context */
                                             echo esc_html(mysql2date($format, $log['created_at'], false));
```

### ⚫ XSS — `includes/class-gsc-error-logs.php:307` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-error-logs.php
+++ b/includes/class-gsc-error-logs.php
@@ -307 +307 @@
+                                        // FIX: esc_html( $log['error_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <td><?php echo esc_html($log['error_id']); ?></td>
```

### ⚫ XSS — `includes/class-gsc-error-logs.php:309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-error-logs.php
+++ b/includes/class-gsc-error-logs.php
@@ -309 +309 @@
+                                            // FIX: esc_html( $log['code'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <span class="sb-error-code" data-code="<?php echo esc_attr($log['code']); ?>">
```

### ⚫ XSS — `includes/class-gsc-error-logs.php:310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-error-logs.php
+++ b/includes/class-gsc-error-logs.php
@@ -310 +310 @@
+                                                // FIX: esc_html( $log['code'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 <?php echo esc_html($log['code']); ?>
```

### ⚫ XSS — `includes/class-gsc-error-logs.php:313` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-error-logs.php
+++ b/includes/class-gsc-error-logs.php
@@ -313 +313 @@
+                                        // FIX: esc_html( $log['message'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <td><?php echo esc_html($log['message']); ?></td>
```

### ⚫ XSS — `includes/class-gsc-error-logs.php:351` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gsc-error-logs.php
+++ b/includes/class-gsc-error-logs.php
@@ -351 +351 @@
+                                                // FIX: esc_html( $log['details'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 <?php echo esc_html($log['details']); ?>
```

---

```
======================================
Round Summary

Target:          gsheetconnector-gravity-forms
Version:         1.4.3
Finding:         broken_access_control via authed-ajax:verify_code_integation
Status:          authz_review
Candidates:      7  FalsePositives(x-verified): 6
Root Cause:      wp_ajax_verify_code_integation -> verify_code_integation()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
