# Vulnerability Scan Report — `make-tables-responsive` v1.8.0

- Generated: 2026-08-06 09:04:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `24c58292f2f4077b85e3da5ff9c8466c2d85d42e223a2ae88a427cb746a204f7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 20 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:214` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -214 +214 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-enable-on-screen-size-below', intval( $_POST['mtr-enable-on-screen-size-below'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:215` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -215 +215 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-multi-row-columns', intval( $_POST['mtr-multi-row-columns'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:222` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -222 +222 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-limit-left-side', mtr_sanitize_number_or_empty( $_POST['mtr-limit-left-side'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:223` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -223 +223 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-limit-right-side', mtr_sanitize_number_or_empty( $_POST['mtr-limit-right-side'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:228` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -228 +228 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-even-row-background-color', sanitize_hex_color( $_POST['mtr-even-row-background-color'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:229` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -229 +229 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-even-row-cell-border-color', sanitize_hex_color( $_POST['mtr-even-row-cell-border-color'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:230` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -230 +230 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-odd-row-background-color', sanitize_hex_color( $_POST['mtr-odd-row-background-color'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:231` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -231 +231 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-odd-row-cell-border-color', sanitize_hex_color( $_POST['mtr-odd-row-cell-border-color'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:305` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -305 +305 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-single-enable-on-screen-size-below', intval( $_POST['mtr-single-enable-on-screen-size-below'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:306` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -306 +306 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-single-row-columns', intval( $_POST['mtr-single-row-columns'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:312` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -312 +312 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-single-row-layout', sanitize_html_class( $_POST['mtr-single-row-layout'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:313` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -313 +313 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-single-row-cell-align', sanitize_html_class( $_POST['mtr-single-row-cell-align'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:315` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -315 +315 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-single-even-row-background-color', sanitize_hex_color( $_POST['mtr-single-even-row-background-color'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:316` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -316 +316 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-single-odd-row-background-color', sanitize_hex_color( $_POST['mtr-single-odd-row-background-color'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:317` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -317 +317 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-single-row-cell-border-color', sanitize_hex_color( $_POST['mtr-single-row-cell-border-color'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:359` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -359 +359 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-exclude-html-classes', mtr_sanitize_html_class_or_id_list( $_POST['mtr-exclude-html-classes'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:360` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -360 +360 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-exclude-html-classes-parent', mtr_sanitize_html_class_or_id_list( $_POST['mtr-exclude-html-classes-parent'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:361` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -361 +361 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-exclude-html-ids', mtr_sanitize_html_class_or_id_list( $_POST['mtr-exclude-html-ids'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:362` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -362 +362 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-exclude-post-page-ids', mtr_sanitize_list_of_numbers( $_POST['mtr-exclude-post-page-ids'] ) );
```

### 🔵 OPTIONS_WRITE — `make-tables-responsive.php:363` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/make-tables-responsive.php
+++ b/make-tables-responsive.php
@@ -363 +363 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'mtr-enable-only-post-page-ids', mtr_sanitize_list_of_numbers( $_POST['mtr-enable-only-post-page-ids'] ) );
```

---

```
======================================
Round Summary

Target:          make-tables-responsive
Version:         1.8.0
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      20  FalsePositives(x-verified): 0
Root Cause:      update_option( 'mtr-enable-on-screen-size-below', intval( $_POST['mtr-enable-on-
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
