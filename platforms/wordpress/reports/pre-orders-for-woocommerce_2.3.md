# Vulnerability Scan Report — `pre-orders-for-woocommerce` v2.3

- Generated: 2026-08-04 02:03:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0ec5b9825ac935189558f26697b6f5f6ad0c8470cee5fd5ad1da9a051f462dc2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 10 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/codestar-framework/classes/comment-options.class.php:261` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar-framework/classes/comment-options.class.php
+++ b/includes/codestar-framework/classes/comment-options.class.php
@@ -261 +261 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/codestar-framework/classes/comment-options.class.php:272` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar-framework/classes/comment-options.class.php
+++ b/includes/codestar-framework/classes/comment-options.class.php
@@ -272 +272 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `includes/codestar-framework/classes/metabox-options.class.php:338` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar-framework/classes/metabox-options.class.php
+++ b/includes/codestar-framework/classes/metabox-options.class.php
@@ -338 +338 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/codestar-framework/classes/metabox-options.class.php:349` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar-framework/classes/metabox-options.class.php
+++ b/includes/codestar-framework/classes/metabox-options.class.php
@@ -349 +349 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `includes/codestar-framework/classes/nav-menu-options.class.php:185` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar-framework/classes/nav-menu-options.class.php
+++ b/includes/codestar-framework/classes/nav-menu-options.class.php
@@ -185 +185 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/codestar-framework/classes/nav-menu-options.class.php:196` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar-framework/classes/nav-menu-options.class.php
+++ b/includes/codestar-framework/classes/nav-menu-options.class.php
@@ -196 +196 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `includes/codestar-framework/classes/profile-options.class.php:176` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar-framework/classes/profile-options.class.php
+++ b/includes/codestar-framework/classes/profile-options.class.php
@@ -176 +176 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/codestar-framework/classes/profile-options.class.php:187` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar-framework/classes/profile-options.class.php
+++ b/includes/codestar-framework/classes/profile-options.class.php
@@ -187 +187 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `includes/codestar-framework/classes/taxonomy-options.class.php:195` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar-framework/classes/taxonomy-options.class.php
+++ b/includes/codestar-framework/classes/taxonomy-options.class.php
@@ -195 +195 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[$field_id] ) + allowlist
 $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `includes/codestar-framework/classes/taxonomy-options.class.php:206` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/codestar-framework/classes/taxonomy-options.class.php
+++ b/includes/codestar-framework/classes/taxonomy-options.class.php
@@ -206 +206 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/codestar-framework/functions/actions.php:123` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:csf-import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax csf_import_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/codestar-framework/functions/actions.php:150` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:csf-reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax csf_reset_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pre-orders-for-woocommerce
Version:         2.3
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      $data[$field_id] = call_user_func( $field['sanitize'], $field_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
