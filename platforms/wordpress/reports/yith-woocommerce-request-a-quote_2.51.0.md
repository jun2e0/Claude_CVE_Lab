# Vulnerability Scan Report — `yith-woocommerce-request-a-quote` v2.51.0

- Generated: 2026-07-23 07:44:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ae1c72b1828083c01a96a4832c72e48bcd2f8788896b0bfe84508c102d1d58e4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `plugin-fw/includes/class-yit-metabox.php:449` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/class-yit-metabox.php
+++ b/plugin-fw/includes/class-yit-metabox.php
@@ -449 +449 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $elements_value[ $key ] ) + allowlist
 $elements_value[ $key ][ $element['id'] ] = call_user_func( $element['yith-sanitize-callback'], $elements_value[ $key ][ $element['id'] ] );
```

### 🟢 RCE — `plugin-fw/includes/class-yit-metabox.php:460` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/class-yit-metabox.php
+++ b/plugin-fw/includes/class-yit-metabox.php
@@ -460 +460 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func( $field['yith-sanitize-callback'], $value );
```

### 🔵 XSS — `plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php:300` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
+++ b/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
@@ -300 +300 @@
+				// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 				echo do_shortcode( apply_filters( 'yith_plugin_fw_gutenberg_shortcode', $shortcode, $current_action ) );
```

### ⚪ XSS — `includes/class.yith-request-quote.php:506` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class.yith-request-quote.php
+++ b/includes/class.yith-request-quote.php
@@ -506 +506 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo $this->remove_item( $posted['key'] ); // phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `plugin-fw/includes/class-yit-metabox.php:86` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_plugin_fw_save_toggle_element_metabox`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_toggle_element() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `plugin-fw/includes/class-yith-bh-onboarding.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_bh_onboarding`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `plugin-fw/includes/class-yit-ajax.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/class-yit-ajax.php
+++ b/plugin-fw/includes/class-yit-ajax.php
@@ -137 +137 @@
+			// FIX: use an allowlist; validate_file($request_include) and restrict to a known base dir
 			$request_include = isset( $_REQUEST['include'] ) && ! is_array( $_REQUEST['include'] ) ? explode( ',', sanitize_text_field( wp_unslash( $_REQUEST['include'] ) ) ) : array();
```

---

```
======================================
Round Summary

Target:          yith-woocommerce-request-a-quote
Version:         2.51.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      $elements_value[ $key ][ $element['id'] ] = call_user_func( $element['yith-sanit
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
