# Vulnerability Scan Report — `woocommerce-currency-switcher` v1.5.1

- Generated: 2026-07-28 00:51:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `622b1c6df0969fabcb7d07dea060685ed4320dd7b54de11870d658469b9e27a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### ⚪ HEADER_INJECTION — `classes/storage.php:139` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/storage.php
+++ b/classes/storage.php
@@ -139 +139 @@
+				// FIX: strip CR/LF and sanitize before header( $key )
 				setcookie( $key, $value, time() + 1 * 24 * 3600 ); // 1 day
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/alert.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woocs_dismiss_alert_`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax woocs_dismiss_alert() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/rate_alert.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woocs_manage_alert`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax manage_alert() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `classes/reports.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/reports.php
+++ b/classes/reports.php
@@ -63 +63 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $tmp )   /* never interpolate raw */
 			$tmp    = $wpdb->get_results( $wpdb->prepare( 'SELECT ID FROM ' . $wpdb->posts . ' WHERE post_type=%s AND post_status IN("' . $order_status . '") AND post_date >= %s AND post_date < %s', 'shop_order', $start_date, $end_date ), ARRAY_N );
```

### ⚫ XSS — `classes/smart-designer.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/smart-designer.php
+++ b/classes/smart-designer.php
@@ -40 +40 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				die( json_encode( $this->get( intval( $_REQUEST['id'] ) ) ) );
```

### ⚫ XSS — `classes/woocs.php:5916` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/woocs.php
+++ b/classes/woocs.php
@@ -5916 +5916 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		<option data-key="<?php echo esc_attr( $key ); ?>" value='<?php echo json_encode( $countries ); ?>' ><?php echo esc_html( $title ); ?></option>
```

---

```
======================================
Round Summary

Target:          woocommerce-currency-switcher
Version:         1.5.1
Finding:         header_injection via setcookie
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      setcookie( $key, $value, time() + 1 * 24 * 3600 ); // 1 day
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
