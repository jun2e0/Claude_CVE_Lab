# Vulnerability Scan Report — `ldap-login-for-intranet-sites` v5.4.3

- Generated: 2026-07-29 02:25:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bf9736123b4fa05f5d510550ec05f9cd69b93f8868cb4f51e09b279ee021cb39`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `class-mo-ldap-local-login.php:260` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/class-mo-ldap-local-login.php
+++ b/class-mo-ldap-local-login.php
@@ -260 +260 @@
+			// FIX: use an allowlist; validate_file($mo_ldap_local_active_tab) and restrict to a known base dir
 			$mo_ldap_local_active_tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'default'; //phpcs:ignore WordPress.Security.NonceVerification.Recommended, - Reading GET parameter from the URL for checking the sub-tab name, doesn't require nonce verification.
```

### ⚪ LFI — `controllers/mo-ldap-local-configuration-controller.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/mo-ldap-local-configuration-controller.php
+++ b/controllers/mo-ldap-local-configuration-controller.php
@@ -13 +13 @@
+// FIX: use an allowlist; validate_file($mo_ldap_local_active_subtab) and restrict to a known base dir
 $mo_ldap_local_active_subtab = isset( $_GET['subtab'] ) ? sanitize_key( wp_unslash( $_GET['subtab'] ) ) : 'ldap-config'; //phpcs:ignore WordPress.Security.NonceVerification.Recommended, - Reading GET parameter from the URL for checking the sub-tab name, doesn't require nonce verification.
```

### ⚪ LFI — `controllers/mo-ldap-local-configuration-controller.php:14` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/mo-ldap-local-configuration-controller.php
+++ b/controllers/mo-ldap-local-configuration-controller.php
@@ -14 +14 @@
+// FIX: use an allowlist; validate_file($mo_ldap_local_active_step) and restrict to a known base dir
 $mo_ldap_local_active_step   = isset( $_GET['step'] ) ? sanitize_key( wp_unslash( $_GET['step'] ) ) : '1'; //phpcs:ignore WordPress.Security.NonceVerification.Recommended, - Reading GET parameter from the URL for checking the sub-tab name, doesn't require nonce verification.
```

### ⚪ LFI — `controllers/mo-ldap-local-main-controller.php:15` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/mo-ldap-local-main-controller.php
+++ b/controllers/mo-ldap-local-main-controller.php
@@ -15 +15 @@
+// FIX: use an allowlist; validate_file($mo_ldap_local_current_page) and restrict to a known base dir
 $mo_ldap_local_current_page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; //phpcs:ignore WordPress.Security.NonceVerification.Recommended, - Reading GET parameter from the URL for checking the sub-tab name, doesn't require nonce verification.
```

### ⚪ LFI — `controllers/mo-ldap-local-main-controller.php:16` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/mo-ldap-local-main-controller.php
+++ b/controllers/mo-ldap-local-main-controller.php
@@ -16 +16 @@
+// FIX: use an allowlist; validate_file($mo_ldap_local_active_tab) and restrict to a known base dir
 $mo_ldap_local_active_tab   = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'default'; //phpcs:ignore WordPress.Security.NonceVerification.Recommended, - Reading GET parameter from the URL for checking the sub-tab name, doesn't require nonce verification.
```

### ⚪ LFI — `views/mo-ldap-local-advance-sync-page.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/mo-ldap-local-advance-sync-page.php
+++ b/views/mo-ldap-local-advance-sync-page.php
@@ -13 +13 @@
+// FIX: use an allowlist; validate_file($mo_ldap_local_current_subtab) and restrict to a known base dir
 $mo_ldap_local_current_subtab = isset( $_GET['subtab'] ) ? sanitize_key( wp_unslash( $_GET['subtab'] ) ) : 'wp-to-ldap-directory_sync'; //phpcs:ignore WordPress.Security.NonceVerification.Recommended, - Reading GET parameter from the URL for checking the sub-tab name, doesn't require nonce verification.
```

### ⚪ LFI — `views/mo-ldap-local-licensing-page.php:17` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/mo-ldap-local-licensing-page.php
+++ b/views/mo-ldap-local-licensing-page.php
@@ -17 +17 @@
+// FIX: use an allowlist; validate_file($mo_ldap_local_site_type) and restrict to a known base dir
 $mo_ldap_local_site_type               = isset( $_GET['sitetype'] ) ? sanitize_key( wp_unslash( $_GET['sitetype'] ) ) : 'singlesite'; //phpcs:ignore WordPress.Security.NonceVerification.Recommended, - Reading GET parameter from the URL for checking the sub-tab name, doesn't require nonce verification.
```

### ⚪ LFI — `views/mo-ldap-local-user-reports.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/mo-ldap-local-user-reports.php
+++ b/views/mo-ldap-local-user-reports.php
@@ -13 +13 @@
+// FIX: use an allowlist; validate_file($mo_ldap_local_current_subtab) and restrict to a known base dir
 $mo_ldap_local_current_subtab = isset( $_GET['subtab'] ) ? sanitize_key( wp_unslash( $_GET['subtab'] ) ) : 'users-report'; //phpcs:ignore WordPress.Security.NonceVerification.Recommended, - Reading GET parameter from the URL for checking the sub-tab name, doesn't require nonce verification.
```

## Cross-verified false positives

### ⚫ XSS — `handlers/class-mo-ldap-local-configuration-handler.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/handlers/class-mo-ldap-local-configuration-handler.php
+++ b/handlers/class-mo-ldap-local-configuration-handler.php
@@ -634 +634 @@
+					// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span"><script> alert("' . esc_js( $error_message ) . '")</script></span>';
```

### ⚫ XSS — `views/mo-ldap-local-ldap-config-page.php:646` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/mo-ldap-local-ldap-config-page.php
+++ b/views/mo-ldap-local-ldap-config-page.php
@@ -646 +646 @@
+							// FIX: esc_html( $_POST['test_username'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo 'value=' . esc_attr( sanitize_text_field( wp_unslash( $_POST['test_username'] ) ) );
```

---

```
======================================
Round Summary

Target:          ldap-login-for-intranet-sites
Version:         5.4.3
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      $mo_ldap_local_active_tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
