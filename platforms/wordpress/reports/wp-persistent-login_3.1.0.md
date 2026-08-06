# Vulnerability Scan Report — `wp-persistent-login` v3.1.0

- Generated: 2026-08-06 00:25:05Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `68c1d95b997cc787e750b853ff6dd91b67b462d4518f08edd3c6e87b5039dacc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🔶 axis_review | 3 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 7 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/wp-persistent-login-settings.php:928` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-settings.php
+++ b/classes/wp-persistent-login-settings.php
@@ -928 +928 @@
+						// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 						class="nav-tab <?php echo ( $tab === NULL ) ? 'nav-tab-active' : ''; ?>"
```

### 🟠 XSS — `classes/wp-persistent-login-settings.php:934` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-settings.php
+++ b/classes/wp-persistent-login-settings.php
@@ -934 +934 @@
+						// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 						class="nav-tab <?php echo ( $tab === 'persistent-login' ) ? 'nav-tab-active' : ''; ?>"
```

### 🟠 XSS — `classes/wp-persistent-login-settings.php:940` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-settings.php
+++ b/classes/wp-persistent-login-settings.php
@@ -940 +940 @@
+						// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 						class="nav-tab <?php echo ( $tab === 'active-logins' ) ? 'nav-tab-active' : ''; ?>"
```

### 🟠 XSS — `classes/wp-persistent-login-settings.php:946` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-settings.php
+++ b/classes/wp-persistent-login-settings.php
@@ -946 +946 @@
+						// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 						class="nav-tab <?php echo ( $tab === 'login-history' ) ? 'nav-tab-active' : ''; ?>"
```

### 🟢 XSS — `classes/wp-persistent-login-dashboard.php:278` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-dashboard.php
+++ b/classes/wp-persistent-login-dashboard.php
@@ -278 +278 @@
+// FIX: esc_html( $persistent_login_enabled )   /* or esc_attr / wp_kses_post depending on context */
 <div class="feature-box<?php echo $persistent_login_enabled ? '' : ' feature-disabled'; ?>">
```

### 🟢 XSS — `classes/wp-persistent-login-dashboard.php:284` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-dashboard.php
+++ b/classes/wp-persistent-login-dashboard.php
@@ -284 +284 @@
+// FIX: esc_html( $persistent_login_enabled )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $persistent_login_enabled ?
```

### 🟢 XSS — `classes/wp-persistent-login-dashboard.php:309` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-dashboard.php
+++ b/classes/wp-persistent-login-dashboard.php
@@ -309 +309 @@
+// FIX: esc_html( $active_logins_enabled )   /* or esc_attr / wp_kses_post depending on context */
 <div class="feature-box<?php echo $active_logins_enabled ? '' : ' feature-disabled'; ?>">
```

### 🟢 XSS — `classes/wp-persistent-login-dashboard.php:315` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-dashboard.php
+++ b/classes/wp-persistent-login-dashboard.php
@@ -315 +315 @@
+// FIX: esc_html( $active_logins_enabled )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $active_logins_enabled ?
```

### 🟢 XSS — `classes/wp-persistent-login-dashboard.php:340` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-dashboard.php
+++ b/classes/wp-persistent-login-dashboard.php
@@ -340 +340 @@
+// FIX: esc_html( $login_history_enabled )   /* or esc_attr / wp_kses_post depending on context */
 <?php // Login History Feature Box ?>                    <div class="feature-box<?php echo $login_history_enabled ? '' : ' feature-disabled'; ?>">
```

### 🟢 XSS — `classes/wp-persistent-login-dashboard.php:346` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-dashboard.php
+++ b/classes/wp-persistent-login-dashboard.php
@@ -346 +346 @@
+// FIX: esc_html( $login_history_enabled )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $login_history_enabled ?
```

### 🟢 OPTIONS_WRITE — `classes/wp-persistent-login-settings.php:108` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-settings.php
+++ b/classes/wp-persistent-login-settings.php
@@ -108 +108 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $updated = update_option( 'persistent_login_feature_flags', $options );
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/wp-persistent-login-settings.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wppl_toggle_feature`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_toggle_feature() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/wp-persistent-login-user-count.php:891` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=persistent_login_user_count_current_role, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/wp-persistent-login-user-count.php:912` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=persistent_login_user_count_offset, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/wp-persistent-login-user-count.php:937` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=persistent_login_last_count, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `classes/wp-persistent-login-dashboard.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/wp-persistent-login-dashboard.php
+++ b/classes/wp-persistent-login-dashboard.php
@@ -75 +75 @@
+                        // FIX: esc_html( $_GET['wppl-msg'] )   /* or esc_attr / wp_kses_post depending on context */
                         <p><strong><?php echo esc_html(urldecode($_GET['wppl-msg'])); ?></strong></p>
```

---

```
======================================
Round Summary

Target:          wp-persistent-login
Version:         3.1.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 1
Root Cause:      class="nav-tab <?php echo ( $tab === NULL ) ? 'nav-tab-active' : ''; ?>"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
