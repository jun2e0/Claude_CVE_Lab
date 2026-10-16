# Vulnerability Scan Report — `wp-security-audit-log` v5.6.7

- Generated: 2026-10-16 09:29:45Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `37fb85be52e2449ff53b576ecbd747f5b0c9c20b9f1ea2cadb093dfabfc9fd81`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 2 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 6 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/ListAdminEvents/class-list-events.php:241` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/ListAdminEvents/class-list-events.php
+++ b/classes/ListAdminEvents/class-list-events.php
@@ -241 +241 @@
+				// FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . \esc_attr( \sanitize_text_field( \wp_unslash( $_GET['orderby'] ) ) ) . '" />'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### 🟠 XSS — `classes/ListAdminEvents/class-list-events.php:245` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/ListAdminEvents/class-list-events.php
+++ b/classes/ListAdminEvents/class-list-events.php
@@ -245 +245 @@
+				// FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="order" value="' . \esc_attr( \sanitize_text_field( \wp_unslash( $_GET['order'] ) ) ) . '" />'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### 🟠 XSS — `classes/ListAdminEvents/class-list-events.php:249` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/ListAdminEvents/class-list-events.php
+++ b/classes/ListAdminEvents/class-list-events.php
@@ -249 +249 @@
+				// FIX: esc_html( $_GET['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="post_mime_type" value="' . \esc_attr( \sanitize_text_field( \wp_unslash( $_GET['post_mime_type'] ) ) ) . '" />'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### 🟠 XSS — `classes/ListAdminEvents/class-list-events.php:253` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/ListAdminEvents/class-list-events.php
+++ b/classes/ListAdminEvents/class-list-events.php
@@ -253 +253 @@
+				// FIX: esc_html( $_GET['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="detached" value="' . \esc_attr( \sanitize_text_field( \wp_unslash( $_GET['detached'] ) ) ) . '" />'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### 🟠 XXE — `classes/WPSensors/class-tablepress-sensor.php:170` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches DOMDocument_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/classes/WPSensors/class-tablepress-sensor.php
+++ b/classes/WPSensors/class-tablepress-sensor.php
@@ -170 +170 @@
+				// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 				$table_details = $tablepress->load( \sanitize_text_field( \wp_unslash( $_POST['tablepress']['id'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
```

### 🟡 XSS — `classes/Helpers/settings/class-settings-builder.php:2364` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Helpers/settings/class-settings-builder.php
+++ b/classes/Helpers/settings/class-settings-builder.php
@@ -2364 +2364 @@
+// FIX: esc_html( $view_data_link )   /* or esc_attr / wp_kses_post depending on context */
 <a style="display:none" class="wsal-primary-button button button-primary button-hero create_custom_notification" href="<?php echo $view_data_link; ?>"><?php esc_html_e( 'Create custom notification', 'wp-security-audit-log' ); ?></a>
```

### 🟡 XSS — `classes/Views/AuditLog.php:457` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Views/AuditLog.php
+++ b/classes/Views/AuditLog.php
@@ -457 +457 @@
+// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 echo '<strong>' . \esc_html( $item ) . ':</strong> <span style="opacity: 0.7;"><pre style="display:inline">' . \esc_html( $value ) . '</pre></span></br>';
```

### 🟡 XSS — `classes/class-wp-security-audit-log.php:928` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-wp-security-audit-log.php
+++ b/classes/class-wp-security-audit-log.php
@@ -928 +928 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_sprintf(
```

### 🔶 PHP_OBJECT_INJECTION — `classes/AbstractView.php:124` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/Helpers/class-upgrade-notice.php:101` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `classes/Views/Settings.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Views/Settings.php
+++ b/classes/Views/Settings.php
@@ -264 +264 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `classes/Views/Settings.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Views/Settings.php
+++ b/classes/Views/Settings.php
@@ -402 +402 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="page" value="<?php echo isset( $_GET['page'] ) ? esc_attr( \sanitize_text_field( wp_unslash( $_GET['page'] ) ) ) : false; ?>" />
```

### ⚫ XSS — `classes/Views/ToggleAlerts.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Views/ToggleAlerts.php
+++ b/classes/Views/ToggleAlerts.php
@@ -236 +236 @@
+					// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="page" value="<?php echo isset( $_GET['page'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['page'] ) ) ) : false; ?>" />
```

---

```
======================================
Round Summary

Target:          wp-security-audit-log
Version:         5.6.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 3
Root Cause:      echo '<input type="hidden" name="orderby" value="' . \esc_attr( \sanitize_text_f
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
