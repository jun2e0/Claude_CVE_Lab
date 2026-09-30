# Vulnerability Scan Report — `groups-404-redirect` v2.0.0

- Generated: 2026-09-30 23:04:12Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dd3873d0373fa21e7e0d141d7d86cf28a3588154a958877244f065db8010478f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🟢 XSS — `groups-404-redirect.php:280` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/groups-404-redirect.php
+++ b/groups-404-redirect.php
@@ -280 +280 @@
+// FIX: esc_html( $redirect_restricted_terms )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf( '<input type="checkbox" name="redirect_restricted_terms" %s />', $redirect_restricted_terms ? ' checked="checked" ' : '' );
```

### 🔵 OPTIONS_WRITE — `groups-404-redirect.php:165` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/groups-404-redirect.php
+++ b/groups-404-redirect.php
@@ -165 +165 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						Groups_Options::update_option( 'groups-404-redirect-to', sanitize_text_field( wp_unslash( $_POST['redirect_to'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
```

### 🔵 OPTIONS_WRITE — `groups-404-redirect.php:171` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/groups-404-redirect.php
+++ b/groups-404-redirect.php
@@ -171 +171 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				Groups_Options::update_option( 'groups-404-redirect-post-id', intval( $_POST['post_id'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
```

### 🔵 OPTIONS_WRITE — `groups-404-redirect.php:183` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/groups-404-redirect.php
+++ b/groups-404-redirect.php
@@ -183 +183 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			Groups_Options::update_option( 'groups-404-redirect-restricted-terms', !empty( $_POST['redirect_restricted_terms'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
```

---

```
======================================
Round Summary

Target:          groups-404-redirect
Version:         2.0.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo sprintf( '<input type="checkbox" name="redirect_restricted_terms" %s />', $
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
