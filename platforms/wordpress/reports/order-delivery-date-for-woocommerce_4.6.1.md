# Vulnerability Scan Report — `order-delivery-date-for-woocommerce` v4.6.1

- Generated: 2026-07-26 04:39:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d5bc0755cc28ff2514656282659cdaae5668cf1271623e2b324477b33960676c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/settings/class-orddd-lite-filter.php:292` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-filter.php
+++ b/includes/settings/class-orddd-lite-filter.php
@@ -292 +292 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( '<option %s value="%s">%s</option>',
```

### 🟡 XSS — `includes/settings/class-orddd-lite-filter.php:301` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-filter.php
+++ b/includes/settings/class-orddd-lite-filter.php
@@ -301 +301 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( '<option %s value="%s">%s</option>',
```

### 🔵 XSS — `includes/settings/class-orddd-lite-delivery-calendar.php:265` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches print, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-delivery-calendar.php
+++ b/includes/settings/class-orddd-lite-delivery-calendar.php
@@ -265 +265 @@
+		// FIX: esc_html( $_GET['download'] )   /* or esc_attr / wp_kses_post depending on context */
 		} elseif ( isset( $_GET['download'] ) && ( $_GET['download'] == 'orddd_data.print' ) && ( ( isset( $_GET['page'] ) && $_GET['page'] = 'orddd_view_orders' ) ) ) {
```

## Cross-verified false positives

### ⚫ XSS — `includes/settings/class-orddd-lite-filter.php:311` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-filter.php
+++ b/includes/settings/class-orddd-lite-filter.php
@@ -311 +311 @@
+		// FIX: esc_html( $startdate )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" name="orddd_lite_custom_startdate" id="orddd_lite_custom_startdate" class="orddd_datepicker" value="<?php echo esc_attr( $startdate ); ?>" style="width:100px;<?php echo $date_display; ?>" placeholder="<?php esc_html_e( 'Start Date', 'order-delivery-date' ); ?>" readonly>
```

### ⚫ XSS — `includes/settings/class-orddd-lite-filter.php:312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-filter.php
+++ b/includes/settings/class-orddd-lite-filter.php
@@ -312 +312 @@
+		// FIX: esc_html( $enddate )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" name="orddd_lite_custom_enddate" id="orddd_lite_custom_enddate" class="orddd_datepicker" value="<?php echo esc_attr( $enddate ); ?>" style="width:100px;<?php echo $date_display; ?>" placeholder="<?php esc_html_e( 'End Date', 'order-delivery-date' ); ?>" readonly>
```

### ⚫ XSS — `includes/settings/class-orddd-lite-time-slot-settings.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-time-slot-settings.php
+++ b/includes/settings/class-orddd-lite-time-slot-settings.php
@@ -108 +108 @@
+		// FIX: esc_html( $orddd_time_slot_for_weekdays )   /* or esc_attr / wp_kses_post depending on context */
 		<p><label><input type="radio" name="orddd_lite_time_slot_for_delivery_days" id="orddd_lite_time_slot_for_delivery_days" value="weekdays"<?php echo esc_attr( $orddd_time_slot_for_weekdays ); ?>/><?php esc_html_e( 'Weekdays', 'order-delivery-date' ); ?></label>
```

### ⚫ XSS — `includes/settings/class-orddd-lite-time-slot-settings.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-time-slot-settings.php
+++ b/includes/settings/class-orddd-lite-time-slot-settings.php
@@ -174 +174 @@
+				// FIX: esc_html( $n )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<option name="' . esc_attr( $n ) . '" value="' . esc_attr( $n ) . '">' . esc_attr( __( $weekdays[ $n ], 'order-delivery-date' ) ) . '</option>' );
```

### ⚫ XSS — `includes/settings/class-orddd-lite-time-slot-settings.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-time-slot-settings.php
+++ b/includes/settings/class-orddd-lite-time-slot-settings.php
@@ -181 +181 @@
+				// FIX: esc_html( $n )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<option name="' . esc_attr( $n ) . '" value="' . esc_attr( $n ) . '">' . esc_attr( __( $weekdays[ $n ], 'order-delivery-date' ) ) . '</option>' );
```

### ⚫ XSS — `includes/settings/class-orddd-lite-time-slot-settings.php:541` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-time-slot-settings.php
+++ b/includes/settings/class-orddd-lite-time-slot-settings.php
@@ -541 +541 @@
+		// FIX: esc_html( $orddd_time_slot_for_weekdays )   /* or esc_attr / wp_kses_post depending on context */
 		<p><label><input type="radio" name="orddd_lite_bulk_time_slot_for_delivery_days" id="orddd_lite_bulk_time_slot_for_delivery_days" value="weekdays"<?php echo esc_attr( $orddd_time_slot_for_weekdays ); ?>/><?php esc_html_e( 'Weekdays', 'order-delivery-date' ); ?></label>
```

### ⚫ XSS — `includes/settings/class-orddd-lite-time-slot-settings.php:596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-time-slot-settings.php
+++ b/includes/settings/class-orddd-lite-time-slot-settings.php
@@ -596 +596 @@
+				// FIX: esc_html( $n )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<option name="' . esc_attr( $n ) . '" value="' . esc_attr( $n ) . '">' . esc_attr( __( $weekdays[ $n ], 'order-delivery-date' ) ) . '</option>' );
```

### ⚫ XSS — `includes/settings/class-orddd-lite-time-slot-settings.php:603` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-time-slot-settings.php
+++ b/includes/settings/class-orddd-lite-time-slot-settings.php
@@ -603 +603 @@
+				// FIX: esc_html( $n )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<option name="' . esc_attr( $n ) . '" value="' . esc_attr( $n ) . '">' . esc_attr( __( $weekdays[ $n ], 'order-delivery-date' ) ) . '</option>' );
```

### ⚫ XSS — `includes/settings/class-orddd-lite-time-slot-settings.php:769` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-orddd-lite-time-slot-settings.php
+++ b/includes/settings/class-orddd-lite-time-slot-settings.php
@@ -769 +769 @@
+			// FIX: esc_html( $n )   /* or esc_attr / wp_kses_post depending on context */
 			printf( '<option name="' . esc_attr( $n ) . '" value="' . esc_attr( $n ) . '">' . esc_attr( __( $weekdays[ $n ], 'order-delivery-date' ) ) . '</option>' );
```

---

```
======================================
Round Summary

Target:          order-delivery-date-for-woocommerce
Version:         4.6.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 9
Root Cause:      printf( '<option %s value="%s">%s</option>',
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
