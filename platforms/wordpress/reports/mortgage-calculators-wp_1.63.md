# Vulnerability Scan Report — `mortgage-calculators-wp` v1.63

- Generated: 2026-08-03 10:18:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `315d9dfc49ce4c7db1e3c28f3e76220bdf6f03fe1f5d2784eb3153d35e4e13b5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/options/update_network_options.php:30` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/options/update_network_options.php
+++ b/includes/options/update_network_options.php
@@ -30 +30 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_site_option( $option, wp_kses_post( wp_unslash( $_POST[ $option ] ) ) );
```

### 🔵 OPTIONS_WRITE — `includes/options/update_network_options.php:33` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/options/update_network_options.php
+++ b/includes/options/update_network_options.php
@@ -33 +33 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_site_option( $option, sanitize_text_field( wp_unslash( $_POST[ $option ] ) ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions/functions.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mcwp_sendmail`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler mcwp_sendmail() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          mortgage-calculators-wp
Version:         1.63
Finding:         options_write via update_site_option
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_site_option( $option, wp_kses_post( wp_unslash( $_POST[ $option ] ) ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
