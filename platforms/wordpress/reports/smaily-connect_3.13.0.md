# Vulnerability Scan Report — `smaily-connect` v3.13.0

- Generated: 2026-09-15 10:20:37Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e716da255b95397221830d42d7535ad8a768b723042f664b2f14311e2f0578f1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### ⚪ OPTIONS_WRITE — `includes/REST/SettingsEndpoint.php:373` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/REST/SettingsEndpoint.php
+++ b/includes/REST/SettingsEndpoint.php
@@ -373 +373 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'smly_plus_transactional_emails_enabled', ! empty( $data['transactionalEmailsEnabled'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/REST/SettingsEndpoint.php:402` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/REST/SettingsEndpoint.php
+++ b/includes/REST/SettingsEndpoint.php
@@ -402 +402 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'smly_plus_order_confirmation_enabled', ! empty( $data['orderConfirmationEnabled'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/REST/SettingsEndpoint.php:403` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/REST/SettingsEndpoint.php
+++ b/includes/REST/SettingsEndpoint.php
@@ -403 +403 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'smly_plus_shipping_confirmation_enabled', ! empty( $data['shippingConfirmationEnabled'] ) );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/Activation.php:131` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Smaily/ContactReconciler.php:174` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/Smaily/Client.php:377` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from RAW-BODY in request - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/smaily-admin-notices.class.php:103` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_notice is [ANY-LOGGED-IN? | HIGH] with guard=smaily_connect_dismiss_notice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          smaily-connect
Version:         3.13.0
Finding:         options_write via update_option
Status:          needs_review
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      update_option( 'smly_plus_transactional_emails_enabled', ! empty( $data['transac
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
