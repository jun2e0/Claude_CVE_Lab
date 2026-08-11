# Vulnerability Scan Report — `timed-content` v2.98

- Generated: 2026-08-11 01:00:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `815ef8fc1c90206ca0e3e73a83b2d645efc1374fb8fafe21a80c900ccf1ee9b6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 14 |

## Cross-verified false positives

### ⚫ XSS — `lib/class-customfieldsinterface.php:246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -246 +246 @@
+							// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<input type="radio" name="' . esc_attr( $field_name ) . '" id="' . esc_attr( $field_name ) . '_' . esc_attr( $value ) . '" value="' . esc_attr( $value ) . '"';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -250 +250 @@
+							// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 							echo ' /><label for="' . esc_attr( $field_name ) . '_' . esc_attr( $value ) . '" style="display: inline;">' . esc_html( $label ) . '</label><br />';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -269 +269 @@
+								// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<option value="' . esc_attr( $value ) . '"';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:295` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -295 +295 @@
+								// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<option value="' . esc_attr( $value ) . '"';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -355 +355 @@
+								// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<input type="checkbox" name="' . esc_attr( $field_name ) . '[]" id="' . esc_attr( $field_name ) . '_' . esc_attr( $value ) . '" value="' . esc_attr( $value ) . '"';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -363 +363 @@
+								// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 								echo ' /><label for="' . esc_attr( $field_name ) . '_' . esc_attr( $value ) . '" style="display: inline;" >' . esc_html( $label ) . '</label><br />';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:380` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -380 +380 @@
+						// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<textarea name="' . esc_attr( $field_name ) . '" id="' . esc_attr( $field_name ) . '" columns="30" rows="3">' . esc_html( $value ) . '</textarea>';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:419` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -419 +419 @@
+						// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="text" name="' . esc_attr( $field_name ) . '" id="' . esc_attr( $field_name ) . '" value="' . esc_attr( $value ) . '" size="7" maxlength="7" style="width: 100px;" />';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:451` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -451 +451 @@
+						// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="text" name="' . esc_attr( $field_name ) . '" id="' . esc_attr( $field_name ) . '" value="' . esc_attr( $value ) . '" style="width: 175px;" />';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:487` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -487 +487 @@
+						// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="text" name="' . esc_attr( $field_name ) . '[date]" id="' . esc_attr( $field_name ) . '_date" value="' . esc_attr( $value['date'] ) . '" style="width: 175px;" />';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:493` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -493 +493 @@
+						// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="text" name="' . esc_attr( $field_name ) . '[time]" id="' . esc_attr( $field_name ) . '_time" value="' . esc_attr( $value['time'] ) . '" style="width: 125px;" />';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:525` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -525 +525 @@
+						// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="text" name="' . esc_attr( $field_name ) . '" id="' . esc_attr( $field_name ) . '" value="' . esc_attr( $value ) . '" size="2" />';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -538 +538 @@
+						// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="hidden" name="' . esc_attr( $field_name ) . '" id="' . esc_attr( $field_name ) . '" value="' . esc_attr( $value ) . ' />';
```

### ⚫ XSS — `lib/class-customfieldsinterface.php:552` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/class-customfieldsinterface.php
+++ b/lib/class-customfieldsinterface.php
@@ -552 +552 @@
+						// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="text" name="' . esc_attr( $field_name ) . '" id="' . esc_attr( $field_name ) . '" value="' . esc_attr( $value ) . ' />';
```

---

```
======================================
Round Summary

Target:          timed-content
Version:         2.98
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 14
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
