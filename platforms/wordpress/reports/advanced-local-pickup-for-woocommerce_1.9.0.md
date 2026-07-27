# Vulnerability Scan Report — `advanced-local-pickup-for-woocommerce` v1.9.0

- Generated: 2026-07-27 09:50:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6aa4930324b9c4fdb89faf9dd69e04fb8093e2fa1761c4c141b14239bbbb8609`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `include/views/wclp-edit-location-form.php:314` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/views/wclp-edit-location-form.php
+++ b/include/views/wclp-edit-location-form.php
@@ -314 +314 @@
+// FIX: json_decode($store_days_val) OR unserialize($store_days_val, ['allowed_classes' => false])
 $store_days_val        = $store_days_serialized ? @unserialize( $store_days_serialized ) : get_option( 'wclp_store_days' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize
```

### 🟡 DESERIALIZE — `include/views/wclp-edit-location-form.php:351` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/views/wclp-edit-location-form.php
+++ b/include/views/wclp-edit-location-form.php
@@ -351 +351 @@
+// FIX: json_decode($store_days_data) OR unserialize($store_days_data, ['allowed_classes' => false])
 $store_days_data  = isset( $location->store_days ) ? @unserialize( $location->store_days ) : get_option( 'wclp_store_days' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize
```

### 🟡 DESERIALIZE — `include/wc-local-pickup-admin.php:916` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/wc-local-pickup-admin.php
+++ b/include/wc-local-pickup-admin.php
@@ -916 +916 @@
+// FIX: json_decode($multi_checkbox_data) OR unserialize($multi_checkbox_data, ['allowed_classes' => false])
 $multi_checkbox_data = isset( $location->store_days ) ? @unserialize( $location->store_days ) : array();
```

### 🟡 DESERIALIZE — `include/wc-local-pickup-admin.php:1057` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/wc-local-pickup-admin.php
+++ b/include/wc-local-pickup-admin.php
@@ -1057 +1057 @@
+// FIX: json_decode($store_days) OR unserialize($store_days, ['allowed_classes' => false])
 $store_days = isset( $location->store_days ) ? @unserialize( $location->store_days ) : array();
```

### 🟣 BROKEN_ACCESS_CONTROL — `include/wc-local-pickup-admin.php:85` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wclp_apply_work_hours`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wclp_apply_work_hours_fun() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `include/customizer/customizer-admin.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/customizer/customizer-admin.php
+++ b/include/customizer/customizer-admin.php
@@ -210 +210 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_kses_post($this->get_preview_email($preview));
```

### ⚫ XSS — `include/customizer/customizer-admin.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/customizer/customizer-admin.php
+++ b/include/customizer/customizer-admin.php
@@ -277 +277 @@
+			// FIX: esc_html( $preview )   /* or esc_attr / wp_kses_post depending on context */
 			echo json_encode( array('success' => true, 'preview' => $preview) );
```

---

```
======================================
Round Summary

Target:          advanced-local-pickup-for-woocommerce
Version:         1.9.0
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      $store_days_val        = $store_days_serialized ? @unserialize( $store_days_seri
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
