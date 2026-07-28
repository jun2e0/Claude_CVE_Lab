# Vulnerability Scan Report — `easy-woocommerce-discounts` v9.2.0

- Generated: 2026-07-28 01:35:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `745254e9da78df613767025c0589835eb2d34050e93af5e3d38742acda3c55e1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 LFI — `admin/class-wccs-admin-select-data-provider.php:52` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/class-wccs-admin-select-data-provider.php
+++ b/admin/class-wccs-admin-select-data-provider.php
@@ -52 +52 @@
+// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 if ( empty( $args['include'] ) && empty( $args['post_id'] ) ) {
```

### 🟢 LFI — `admin/class-wccs-admin-select-data-provider.php:84` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/class-wccs-admin-select-data-provider.php
+++ b/admin/class-wccs-admin-select-data-provider.php
@@ -84 +84 @@
+// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 if ( empty( $args['include'] ) && empty( $args['post_id'] ) ) {
```

### 🟢 LFI — `includes/class-wccs-products.php:109` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/class-wccs-products.php
+++ b/includes/class-wccs-products.php
@@ -109 +109 @@
+// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 if ( ! empty( $args['include'] ) ) {
```

### 🔵 LFI — `admin/class-wccs-admin-ajax.php:601` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wccs-admin-ajax.php
+++ b/admin/class-wccs-admin-ajax.php
@@ -601 +601 @@
+			// FIX: use an allowlist; validate_file($items) and restrict to a known base dir
 			$items = WCCS_Admin_Select_Data_Provider::get_products( array( 'include' => is_array( $_POST['options'] ) ? array_map( 'WCCS_Helpers::maybe_get_exact_item_id', $_POST['options'] ) : array( WCCS_Helpers::maybe_get_exact_item_id( $_POST['options'] ) ) ) );
```

### 🔵 LFI — `admin/class-wccs-admin-ajax.php:603` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wccs-admin-ajax.php
+++ b/admin/class-wccs-admin-ajax.php
@@ -603 +603 @@
+			// FIX: use an allowlist; validate_file($items) and restrict to a known base dir
 			$items = WCCS_Admin_Select_Data_Provider::get_variations( array( 'include' => is_array( $_POST['options'] ) ? array_map( 'WCCS_Helpers::maybe_get_exact_item_id', $_POST['options'] ) : array( WCCS_Helpers::maybe_get_exact_item_id( $_POST['options'] ) ) ) );
```

### 🔵 LFI — `admin/class-wccs-admin-ajax.php:605` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wccs-admin-ajax.php
+++ b/admin/class-wccs-admin-ajax.php
@@ -605 +605 @@
+			// FIX: use an allowlist; validate_file($items) and restrict to a known base dir
 			$items = WCCS()->products->get_categories( array( 'include' => array_map( 'WCCS_Helpers::maybe_get_exact_category_id', $_POST['options'] ) ) );
```

## Cross-verified false positives

### ⚫ LFI — `includes/helpers/class-wccs-helpers.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/helpers/class-wccs-helpers.php
+++ b/includes/helpers/class-wccs-helpers.php
@@ -428 +428 @@
+			// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 			$data = file_get_contents( 'php://input' );
```

### ⚫ LFI — `admin/class-wccs-admin-ajax.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wccs-admin-ajax.php
+++ b/admin/class-wccs-admin-ajax.php
@@ -102 +102 @@
+				// FIX: use an allowlist; validate_file($meta_data['include']) and restrict to a known base dir
 				$meta_data['include'] = ! empty( $_POST['include'] ) ? map_deep( $_POST['include'], 'sanitize_text_field' ) : array();
```

---

```
======================================
Round Summary

Target:          easy-woocommerce-discounts
Version:         9.2.0
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      if ( empty( $args['include'] ) && empty( $args['post_id'] ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
