# Vulnerability Scan Report — `melapress-login-security` v2.3.0

- Generated: 2026-07-19 08:05:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4728222d0793bb62efbb4e4e34b5a61bf840e0895f9128dcea86798fd35b6e17`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/templates/help/index.php:41` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/templates/help/index.php
+++ b/admin/templates/help/index.php
@@ -41 +41 @@
+// FIX: use an allowlist; validate_file($current_tab) and restrict to a known base dir
 require_once $current_tab . '.php';
```

### 🟢 DESERIALIZE — `app/modules/class-security-prompt.php:445` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $all_or_single)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/app/modules/class-security-prompt.php
+++ b/app/modules/class-security-prompt.php
@@ -445 +445 @@
+// FIX: json_decode($users_responses) OR unserialize($users_responses, ['allowed_classes' => false])
 $users_responses = isset( $users_responses[0] ) ? maybe_unserialize( $users_responses[0] ) : array();
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/enforcers/class-check-user-expiry.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_password_expiry_soon_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_password_expiry_soon_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/templates/admin-form.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/templates/admin-form.php
+++ b/admin/templates/admin-form.php
@@ -66 +66 @@
+			// FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( add_query_arg( 'page', 'mls-policies', network_admin_url( 'admin.php' ) ) ); ?>" class="nav-tab<?php echo empty( $current_tab ) && ! isset( $_REQUEST['tab'] ) ? ' nav-tab-active' : ''; //phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>"><?php esc_html_e( 'Site-wide policies', 'melapress-login-security' ); ?></a>
```

### ⚫ XSS — `app/modules/class-security-prompt.php:594` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/modules/class-security-prompt.php
+++ b/app/modules/class-security-prompt.php
@@ -594 +594 @@
+					// FIX: esc_html( $display_none )   /* or esc_attr / wp_kses_post depending on context */
 					<div id="mls-security-prompt" <?php echo esc_attr( $display_none ); ?>>
```

---

```
======================================
Round Summary

Target:          melapress-login-security
Version:         2.3.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      require_once $current_tab . '.php';
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
