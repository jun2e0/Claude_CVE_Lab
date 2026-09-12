# Vulnerability Scan Report — `woo-disable-email-notifications` v1.0.3

- Generated: 2026-09-12 11:23:18Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5b3cb2fbf1613f35d0b65db311d619afc7ba110f47eb523ebbadb6e9b6776f74`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 4 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 10 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/codestar/classes/comment-options.class.php:276` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar/classes/comment-options.class.php
+++ b/includes/codestar/classes/comment-options.class.php
@@ -276 +276 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/codestar/classes/comment-options.class.php:287` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar/classes/comment-options.class.php
+++ b/includes/codestar/classes/comment-options.class.php
@@ -287 +287 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `includes/codestar/classes/metabox-options.class.php:354` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar/classes/metabox-options.class.php
+++ b/includes/codestar/classes/metabox-options.class.php
@@ -354 +354 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/codestar/classes/metabox-options.class.php:365` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar/classes/metabox-options.class.php
+++ b/includes/codestar/classes/metabox-options.class.php
@@ -365 +365 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `includes/codestar/classes/nav-menu-options.class.php:183` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar/classes/nav-menu-options.class.php
+++ b/includes/codestar/classes/nav-menu-options.class.php
@@ -183 +183 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/codestar/classes/nav-menu-options.class.php:194` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar/classes/nav-menu-options.class.php
+++ b/includes/codestar/classes/nav-menu-options.class.php
@@ -194 +194 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `includes/codestar/classes/profile-options.class.php:174` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar/classes/profile-options.class.php
+++ b/includes/codestar/classes/profile-options.class.php
@@ -174 +174 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/codestar/classes/profile-options.class.php:185` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar/classes/profile-options.class.php
+++ b/includes/codestar/classes/profile-options.class.php
@@ -185 +185 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `includes/codestar/classes/taxonomy-options.class.php:211` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar/classes/taxonomy-options.class.php
+++ b/includes/codestar/classes/taxonomy-options.class.php
@@ -211 +211 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/codestar/classes/taxonomy-options.class.php:222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar/classes/taxonomy-options.class.php
+++ b/includes/codestar/classes/taxonomy-options.class.php
@@ -222 +222 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/codestar/functions/actions.php:123` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:csf-import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax csf_import_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/codestar/functions/actions.php:150` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:csf-reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax csf_reset_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/codestar/views/quickstart.php:62` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=my_framework)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/codestar/views/quickstart.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=my_framework)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/codestar/views/welcome.php:111` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=csf_demo_mode, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/codestar/classes/admin-options.class.php:225` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `runtime-decided call`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_save is [NO-GUARD | CRITICAL] with guard=wp_ajax_csf_ and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-disable-email-notifications
Version:         1.0.3
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      16  FalsePositives(x-verified): 0
Root Cause:      $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
