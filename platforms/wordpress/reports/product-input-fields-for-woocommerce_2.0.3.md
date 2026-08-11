# Vulnerability Scan Report — `product-input-fields-for-woocommerce` v2.0.3

- Generated: 2026-08-11 05:51:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `93fd9d2fd4e57f43132001078f8e0db1abd97861dc12e92859e362b2e8de1b9a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 4 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/class-pif-cart.php:207` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/class-pif-cart.php
+++ b/includes/class-pif-cart.php
@@ -207 +207 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					move_uploaded_file( $_FILES[ $field_name ]['tmp_name'], $tmp_dest_file ); // phpcs:ignore
```

### 🔵 OPTIONS_WRITE — `includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php:233` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php
+++ b/includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php
@@ -233 +233 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $this->plugin_short_name . '_allow_tracking', isset( $_GET[ $this->plugin_short_name . '_tracker_optin' ] ) ? 'yes' : 'no' ); // phpcs:ignore
```

### 🔶 XSS — `includes/class-pif-product.php:211` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=woocommerce_currency_pos)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/class-pif-product.php:216` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=woocommerce_currency_pos)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/class-pif-cart.php:178` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in get_product_input_fields (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php:233` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_allow_tracking, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          product-input-fields-for-woocommerce
Version:         2.0.3
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      move_uploaded_file( $_FILES[ $field_name ]['tmp_name'], $tmp_dest_file ); // php
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
