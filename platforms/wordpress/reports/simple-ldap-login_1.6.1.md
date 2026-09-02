# Vulnerability Scan Report — `simple-ldap-login` v1.6.1

- Generated: 2026-09-02 05:53:26Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4c7f744a6c5300e2aad4e4f2a3fe926507371987a7a05e2211051d4c229ee54f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `Simple-LDAP-Login-Admin.php:22` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/Simple-LDAP-Login-Admin.php
+++ b/Simple-LDAP-Login-Admin.php
@@ -22 +22 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <form method="post" action="<?php echo str_replace( '%7E', '~', $_SERVER['REQUEST_URI']); ?>">
```

## Cross-verified false positives

### ⚫ XSS — `Simple-LDAP-Login-Admin.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Simple-LDAP-Login-Admin.php
+++ b/Simple-LDAP-Login-Admin.php
@@ -16 +16 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url( add_query_arg( array( 'tab' => 'simple' ), sanitize_text_field( $_SERVER['REQUEST_URI'] ) ) ); ?>" class="nav-tab <?php echo esc_attr( $active_tab == 'simple' ? 'nav-tab-active' : '' ); ?>">Simple</a>
```

### ⚫ XSS — `Simple-LDAP-Login-Admin.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Simple-LDAP-Login-Admin.php
+++ b/Simple-LDAP-Login-Admin.php
@@ -17 +17 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url( add_query_arg( array( 'tab' => 'advanced' ), sanitize_text_field( $_SERVER['REQUEST_URI'] ) ) ); ?>" class="nav-tab <?php echo esc_attr( $active_tab == 'advanced' ? 'nav-tab-active' : '' ); ?>">Advanced</a>
```

### ⚫ XSS — `Simple-LDAP-Login-Admin.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Simple-LDAP-Login-Admin.php
+++ b/Simple-LDAP-Login-Admin.php
@@ -18 +18 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url( add_query_arg( array( 'tab' => 'user' ), sanitize_text_field( $_SERVER['REQUEST_URI'] ) ) ); ?>" class="nav-tab <?php echo esc_attr( $active_tab == 'user' ? 'nav-tab-active' : '' ); ?>">User</a>
```

### ⚫ XSS — `Simple-LDAP-Login-Admin.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Simple-LDAP-Login-Admin.php
+++ b/Simple-LDAP-Login-Admin.php
@@ -19 +19 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url( add_query_arg( array( 'tab' => 'help' ), sanitize_text_field( $_SERVER['REQUEST_URI'] ) ) ); ?>" class="nav-tab <?php echo esc_attr( $active_tab == 'help' ? 'nav-tab-active' : '' ); ?>">Help</a>
```

---

```
======================================
Round Summary

Target:          simple-ldap-login
Version:         1.6.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 4
Root Cause:      <form method="post" action="<?php echo str_replace( '%7E', '~', $_SERVER['REQUES
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
