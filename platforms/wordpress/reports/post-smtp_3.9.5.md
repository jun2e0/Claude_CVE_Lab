# Vulnerability Scan Report — `post-smtp` v3.9.5

- Generated: 2026-07-23 02:25:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `826adf5956e6e8efa47e935511ab619c926d52aa883d16dd0a1b9dc8459767cc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 5 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 LFI — `Postman/Wizard/NewWizard.php:1746` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/Postman/Wizard/NewWizard.php
+++ b/Postman/Wizard/NewWizard.php
@@ -1746 +1746 @@
+          // FIX: use an allowlist; validate_file($required) and restrict to a known base dir
           <input class="office_365-require" type="hidden" '.$required.'  data-error="Please authenticate by clicking Connect to Office 365" />
```

### 🟠 LFI — `Postman/Wizard/NewWizard.php:1771` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/Postman/Wizard/NewWizard.php
+++ b/Postman/Wizard/NewWizard.php
@@ -1771 +1771 @@
+                // FIX: use an allowlist; validate_file($html) and restrict to a known base dir
                 $html .= '<input class="office_365-require" type="hidden" ' . esc_attr( $required ) . ' value="' . ( ( $has_access_token && $has_email ) ? '1' : '' ) . '" data-error="' . esc_attr__( 'Please authenticate by clicking Connect to Office 365 API', 'post-smtp' ) . '" />';
```

### 🟢 DESERIALIZE — `Postman/Dashboard/includes/rest-api/v1/class-psd-rest-api.php:236` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/Postman/Dashboard/includes/rest-api/v1/class-psd-rest-api.php
+++ b/Postman/Dashboard/includes/rest-api/v1/class-psd-rest-api.php
@@ -236 +236 @@
+// FIX: json_decode($headers) OR unserialize($headers, ['allowed_classes' => false])
 $headers = is_serialized( $log['original_headers'] ) ? unserialize( $log['original_headers'] ) : $log['original_headers'];
```

### 🔵 XSS — `Postman/PostmanEmailLogs.php:68` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Postman/PostmanEmailLogs.php
+++ b/Postman/PostmanEmailLogs.php
@@ -68 +68 @@
+            // FIX: esc_html( $_GET['print'] )   /* or esc_attr / wp_kses_post depending on context */
             if( isset( $_GET['print'] ) && $_GET['print'] == 1  ) {
```

### ⚪ XSS — `Postman/Mobile/includes/phpqrcode/index.php:72` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Postman/Mobile/includes/phpqrcode/index.php
+++ b/Postman/Mobile/includes/phpqrcode/index.php
@@ -72 +72 @@
-    echo '<img src="'.$PNG_WEB_DIR.basename($filename).'" /><hr/>';  
+    // FIX: esc_html( $PNG_WEB_DIR )   /* or esc_attr / wp_kses_post depending on context */
+    echo '<img src="'.$PNG_WEB_DIR.basename($filename).'" /><hr/>';
```

### 🟣 BROKEN_ACCESS_CONTROL — `Postman/PostmanViewController.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_version_notify`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_version_notify() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Postman/PostmanViewController.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_donation_notify`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_donation_notify() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Postman/PostmanViewController.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ps-discard-less-secure-notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax discard_less_secure_notification() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Postman/Postman-Email-Log/PostmanEmailLogMigration.php:100` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ps-migrate-logs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax migrate_logs() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Postman/Wizard/NewWizard.php:101` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ps-save-wizard`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_wizard() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/class-freemius.php:25385` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25385 +25385 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `Postman/Wizard/NewWizard.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Postman/Wizard/NewWizard.php
+++ b/Postman/Wizard/NewWizard.php
@@ -154 +154 @@
+                // FIX: esc_html( $socket )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="ps-wizard-outer <?php echo esc_attr( $socket ); ?>">
```

### ⚫ XSS — `Postman/Wizard/NewWizard.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Postman/Wizard/NewWizard.php
+++ b/Postman/Wizard/NewWizard.php
@@ -158 +158 @@
+                                // FIX: esc_html( $in_active )   /* or esc_attr / wp_kses_post depending on context */
                                 <tr class="ps-wizard-step-start <?php echo esc_attr( $in_active ) ?>">
```

### ⚫ XSS — `Postman/Wizard/NewWizard.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Postman/Wizard/NewWizard.php
+++ b/Postman/Wizard/NewWizard.php
@@ -163 +163 @@
+                                // FIX: esc_html( $is_active )   /* or esc_attr / wp_kses_post depending on context */
                                 <tr class="ps-wizard-step-between <?php echo esc_attr( $is_active ) ?>">
```

### ⚫ XSS — `Postman/Wizard/NewWizard.php:380` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Postman/Wizard/NewWizard.php
+++ b/Postman/Wizard/NewWizard.php
@@ -380 +380 @@
+                                                // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                                                 <div class="ps-form-ui ps-wizard-socket <?php echo esc_attr( $key ); ?>" <?php echo $active_socket; ?>>
```

### ⚫ XSS — `Postman/Wizard/NewWizard.php:557` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Postman/Wizard/NewWizard.php
+++ b/Postman/Wizard/NewWizard.php
@@ -557 +557 @@
+                                // FIX: esc_html( $_GET['success'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <p class="ps-wizard-success"><?php echo ( isset( $_GET['success'] ) && isset( $_GET['msg'] ) ) ? sanitize_text_field( $_GET['msg'] ) : ''; ?></p>
```

### ⚫ XSS — `Postman/Wizard/NewWizard.php:558` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Postman/Wizard/NewWizard.php
+++ b/Postman/Wizard/NewWizard.php
@@ -558 +558 @@
+                                // FIX: esc_html( $_GET['success'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <p class="ps-wizard-error"><?php echo ( !isset( $_GET['success'] ) && isset( $_GET['msg'] ) ) ? sanitize_text_field( $_GET['msg'] ) : ''; ?></p>
```

---

```
======================================
Round Summary

Target:          post-smtp
Version:         3.9.5
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 8
Root Cause:      <input class="office_365-require" type="hidden" '.$required.'  data-error="Pleas
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
