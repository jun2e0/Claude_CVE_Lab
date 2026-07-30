# Vulnerability Scan Report — `bdthemes-prime-slider-lite` v4.4.4

- Generated: 2026-07-30 08:34:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `05919ad88847730a97b4a7671ae998aed8e057844f60dd676275457ebfda66d2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 6 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/helper.php:580` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -580 +580 @@
+// FIX: esc_html( $custom_css )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_strip_all_tags( $custom_css ) . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Raw CSS is intentionally not escaped; tags are stripped and saving is restricted to admins.
```

### 🟢 XSS — `includes/helper.php:588` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -588 +588 @@
+// FIX: esc_html( $custom_js )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_js . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Raw admin-authored JS output; saving is restricted to admins.
```

### 🟢 XSS — `includes/helper.php:607` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -607 +607 @@
+// FIX: esc_html( $custom_css_2 )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_strip_all_tags( $custom_css_2 ) . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Raw CSS is intentionally not escaped; tags are stripped and saving is restricted to admins.
```

### 🟢 XSS — `includes/helper.php:615` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -615 +615 @@
+// FIX: esc_html( $custom_js_2 )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_js_2 . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Raw admin-authored JS output; saving is restricted to admins.
```

### 🔵 OPTIONS_WRITE — `admin/admin-settings.php:3864` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings.php
+++ b/admin/admin-settings.php
@@ -3864 +3864 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'ps_custom_css', $custom_css );
```

### 🔵 OPTIONS_WRITE — `admin/admin-settings.php:3865` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings.php
+++ b/admin/admin-settings.php
@@ -3865 +3865 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'ps_custom_js', $custom_js );
```

### 🔵 OPTIONS_WRITE — `admin/admin-settings.php:3866` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings.php
+++ b/admin/admin-settings.php
@@ -3866 +3866 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'ps_custom_css_2', $custom_css_2 );
```

### 🔵 OPTIONS_WRITE — `admin/admin-settings.php:3867` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings.php
+++ b/admin/admin-settings.php
@@ -3867 +3867 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'ps_custom_js_2', $custom_js_2 );
```

### 🔵 OPTIONS_WRITE — `admin/admin-settings.php:3868` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings.php
+++ b/admin/admin-settings.php
@@ -3868 +3868 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'ps_excluded_pages', $excluded_pages );
```

### 🔵 OPTIONS_WRITE — `admin/class-settings-api.php:956` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-settings-api.php
+++ b/admin/class-settings-api.php
@@ -956 +956 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $moudle_id, $_POST[ $moudle_id ] );
```

---

```
======================================
Round Summary

Target:          bdthemes-prime-slider-lite
Version:         4.4.4
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 0
Root Cause:      echo wp_strip_all_tags( $custom_css ) . "\n"; // phpcs:ignore WordPress.Security
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
