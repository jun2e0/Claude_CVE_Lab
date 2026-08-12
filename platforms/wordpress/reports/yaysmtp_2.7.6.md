# Vulnerability Scan Report — `yaysmtp` v2.7.6

- Generated: 2026-08-12 01:15:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `963371d78fc3340ebf03cb452b2331a7e1c6446e8344ebae5f0fa7704d481bb7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 9 |
| 🟣 authz_review | 5 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `vendor_google_microsoft/google/auth/src/CredentialsLoader.php:96` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/vendor_google_microsoft/google/auth/src/CredentialsLoader.php
+++ b/vendor_google_microsoft/google/auth/src/CredentialsLoader.php
@@ -96 +96 @@
+        // FIX: use an allowlist; validate_file($jsonKey) and restrict to a known base dir
         $jsonKey = file_get_contents($path);
```

### 🟠 LFI — `vendor_google_microsoft/google/auth/src/CredentialsLoader.php:124` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/vendor_google_microsoft/google/auth/src/CredentialsLoader.php
+++ b/vendor_google_microsoft/google/auth/src/CredentialsLoader.php
@@ -124 +124 @@
+        // FIX: use an allowlist; validate_file($jsonKey) and restrict to a known base dir
         $jsonKey = file_get_contents($path);
```

### 🟡 DESERIALIZE — `includes/Functions.php:547` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Functions.php
+++ b/includes/Functions.php
@@ -547 +547 @@
+// FIX: json_decode($emailTo) OR unserialize($emailTo, ['allowed_classes' => false])
 $emailTo = maybe_unserialize( $result->email_to );
```

### 🟡 DESERIALIZE — `includes/Functions.php:761` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Functions.php
+++ b/includes/Functions.php
@@ -761 +761 @@
+// FIX: json_decode($emailTo) OR unserialize($emailTo, ['allowed_classes' => false])
 $emailTo   = maybe_unserialize( $resultQuery->email_to );
```

### 🟡 XSS — `vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php:407` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php
+++ b/vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php
@@ -407 +407 @@
+// FIX: esc_html( $sections['changelog'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="background:#fff;padding:10px;">' . \wp_kses_post($sections['changelog']) . '</div>';
```

### 🟢 OPTIONS_WRITE — `includes/Functions.php:117` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Functions.php
+++ b/includes/Functions.php
@@ -117 +117 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'yaysmtp_settings', $yaysmtpSettings );
```

### 🟢 OPTIONS_WRITE — `includes/Functions.php:146` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Functions.php
+++ b/includes/Functions.php
@@ -146 +146 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'yaysmtp_settings', $yaysmtpSettings );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Functions.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaysmtp_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax saveSettings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Functions.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaysmtp_save_addition_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax saveAdditionSettings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Functions.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaysmtp_gmail_remove_auth_fallback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax gmailRemoveAuthFallback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Functions.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaysmtp_set_email_logs_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax setYaySmtpEmailLogSetting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Functions.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaysmtp_mark_reviewed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax markReviewed() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `vendor_amazon/GuzzleHttp/Psr7/Uri.php:252` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from UNSLASHED-REQUEST in withoutQueryValue - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `vendor_amazon/GuzzleHttp/Psr7/Uri.php:279` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from UNSLASHED-REQUEST in withQueryValue - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `vendor-prefixed/src/License/RestAPI.php:52` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_license is [ANY-LOGGED-IN? | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `vendor-prefixed/src/License/RestAPI.php:73` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler remove_license is [ANY-LOGGED-IN? | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/Functions.php:607` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler setYaySmtpEmailLogSetting is [NO-GUARD | HIGH] with guard=wp_ajax_yaysmtp_set_email_logs_setting and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/Functions.php:683` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler deleteEmailLogs is [NO-GUARD | HIGH] with guard=wp_ajax_yaysmtp_delete_email_logs and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/Functions.php:722` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler deleteAllEmailLogs is [NO-GUARD | HIGH] with guard=wp_ajax_yaysmtp_delete_all_email_logs and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/ImportSettingsOtherPlugins.php:85` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler importSmtpSettings is [NO-GUARD | HIGH] with guard=wp_ajax_yaysmtp_import_smtp_settings and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/ImportSettingsOtherPlugins.php:117` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler importSmtpEmailLogs is [NO-GUARD | HIGH] with guard=wp_ajax_yaysmtp_import_smtp_email_logs and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php:401` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php
+++ b/vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php
@@ -401 +401 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             \delete_option(\md5('edd_plugin_' . \sanitize_key($_REQUEST['plugin']) . '_' . $this->beta . '_version_info'));
```

---

```
======================================
Round Summary

Target:          yaysmtp
Version:         2.7.6
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      21  FalsePositives(x-verified): 1
Root Cause:      $jsonKey = file_get_contents($path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
