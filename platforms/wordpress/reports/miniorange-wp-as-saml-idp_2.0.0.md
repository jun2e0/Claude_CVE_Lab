# Vulnerability Scan Report — `miniorange-wp-as-saml-idp` v2.0.0

- Generated: 2026-08-23 10:16:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1b14731dc2335a909e577b7d2c9095ea3ce6c6b480fd8c43e7b2fe127b4981c1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `handler/RegistrationHandler.php:125` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_site_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/handler/RegistrationHandler.php
+++ b/handler/RegistrationHandler.php
@@ -125 +125 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_site_option( 'mo_idp_verify_customer', sanitize_text_field( wp_unslash( $_POST['option'] ) ) === 'remove_idp_account' );
```

### 🟠 OPTIONS_WRITE — `handler/RegistrationHandler.php:127` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_site_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/handler/RegistrationHandler.php
+++ b/handler/RegistrationHandler.php
@@ -127 +127 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_site_option( 'mo_idp_new_registration', sanitize_text_field( wp_unslash( $_POST['option'] ) ) === 'mo_idp_go_back' );
```

### 🟢 LFI — `helper/utilities/MoIDPUtility.php:469` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_name)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/helper/utilities/MoIDPUtility.php
+++ b/helper/utilities/MoIDPUtility.php
@@ -469 +469 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = file_get_contents( $file_name );
```

---

```
======================================
Round Summary

Target:          miniorange-wp-as-saml-idp
Version:         2.0.0
Finding:         options_write via update_site_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_site_option( 'mo_idp_verify_customer', sanitize_text_field( wp_unslash( $
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
