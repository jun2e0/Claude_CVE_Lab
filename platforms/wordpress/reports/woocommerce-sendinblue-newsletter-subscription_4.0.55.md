# Vulnerability Scan Report — `woocommerce-sendinblue-newsletter-subscription` v4.0.55

- Generated: 2026-07-31 15:02:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `343115140b0e1b2fab272a1c4734e61decc4d382cd7ace538cbfa7bae8615f89`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `src/managers/api-manager.php:736` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/managers/api-manager.php
+++ b/src/managers/api-manager.php
@@ -736 +736 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         (get_option(SENDINBLUE_WC_SETTINGS, null) !== null) ? update_option(SENDINBLUE_WC_SETTINGS, $body) : add_option(SENDINBLUE_WC_SETTINGS, $body);
```

### 🟠 OPTIONS_WRITE — `src/managers/api-manager.php:750` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/managers/api-manager.php
+++ b/src/managers/api-manager.php
@@ -750 +750 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option(SENDINBLUE_WC_EMAIL_SETTINGS, $body);
```

### 🟠 HEADER_INJECTION — `src/managers/cart-events-manager.php:159` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/src/managers/cart-events-manager.php
+++ b/src/managers/cart-events-manager.php
@@ -159 +159 @@
+            // FIX: strip CR/LF and sanitize before header( $_COOKIE['email_id'] )
             setcookie('email_id', $_COOKIE['email_id'] = $email, time() + 86400, '/');
```

### ⚪ OPTIONS_WRITE — `src/managers/api-manager.php:736` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/managers/api-manager.php
+++ b/src/managers/api-manager.php
@@ -736 +736 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         (get_option(SENDINBLUE_WC_SETTINGS, null) !== null) ? update_option(SENDINBLUE_WC_SETTINGS, $body) : add_option(SENDINBLUE_WC_SETTINGS, $body);
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/managers/admin-manager.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sendinblue_dismiss_security_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismissSecurityBanner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-sendinblue-newsletter-subscription
Version:         4.0.55
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      (get_option(SENDINBLUE_WC_SETTINGS, null) !== null) ? update_option(SENDINBLUE_W
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
