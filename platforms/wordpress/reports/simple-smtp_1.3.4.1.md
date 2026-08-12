# Vulnerability Scan Report — `simple-smtp` v1.3.4.1

- Generated: 2026-08-12 08:37:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc7695648c201955ac1dc05586fe454ad1109af22054ffce4f0f7b7194fd6a2f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `src/settings/class-multisite.php:190` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/settings/class-multisite.php
+++ b/src/settings/class-multisite.php
@@ -190 +190 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_network_option( $site->blog_id, 'wpssmtp_disable_settings', $set_val );
```

### 🔵 OPTIONS_WRITE — `src/settings/class-multisite.php:191` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/settings/class-multisite.php
+++ b/src/settings/class-multisite.php
@@ -191 +191 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_network_option( $site->blog_id, 'wpssmtp_disable_logging', $log_val );
```

## Cross-verified false positives

### ⚫ XSS — `src/mail/class-mailview.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/mail/class-mailview.php
+++ b/src/mail/class-mailview.php
@@ -71 +71 @@
+									// FIX: esc_html( $log )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo wp_kses_post( wpautop( $log->get_body() ) ); ?>
```

---

```
======================================
Round Summary

Target:          simple-smtp
Version:         1.3.4.1
Finding:         options_write via update_site_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      update_network_option( $site->blog_id, 'wpssmtp_disable_settings', $set_val );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
