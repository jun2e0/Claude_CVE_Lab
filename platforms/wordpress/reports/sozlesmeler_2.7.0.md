# Vulnerability Scan Report — `sozlesmeler` v2.7.0

- Generated: 2026-08-17 08:55:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c55ba13e102946f6eda4d735418f9457f8ec604b1c09aa6e5c5eb3e7f40cc8ff`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 11 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `woocontracts.php:498` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -498 +498 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option('woocontracts_baslik', $woocontractsbaslik);
```

### 🔵 OPTIONS_WRITE — `woocontracts.php:502` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -502 +502 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option('woocontracts_1_baslik', $woocontracts1baslik);
```

### 🔵 OPTIONS_WRITE — `woocontracts.php:506` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -506 +506 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option('woocontracts_2_baslik', $woocontracts2baslik);
```

### 🔵 OPTIONS_WRITE — `woocontracts.php:510` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -510 +510 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option('woocontracts_3_baslik', $woocontracts3baslik);
```

### 🔵 OPTIONS_WRITE — `woocontracts.php:514` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -514 +514 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option('woocontracts_1_yaz', $woocontracts1yaz);
```

### 🔵 OPTIONS_WRITE — `woocontracts.php:518` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -518 +518 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option('woocontracts_2_yaz', $woocontracts2yaz);
```

### 🔵 OPTIONS_WRITE — `woocontracts.php:522` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -522 +522 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option('woocontracts_3_yaz', $woocontracts3yaz);
```

### 🔵 OPTIONS_WRITE — `woocontracts.php:525` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -525 +525 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('woocontracts_1a', $woocontracts1a);
```

### 🔵 OPTIONS_WRITE — `woocontracts.php:527` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -527 +527 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('woocontracts_2a', $woocontracts2a);
```

### 🔵 OPTIONS_WRITE — `woocontracts.php:529` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -529 +529 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('woocontracts_3a', $woocontracts3a);
```

### 🔵 OPTIONS_WRITE — `woocontracts.php:539` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -539 +539 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('woocontracts_TCR', $wctrTCR);
```

## Cross-verified false positives

### ⚫ XSS — `woocontracts.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -168 +168 @@
+		// FIX: esc_html( $woocontractsbaslik )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_kses_post($woocontractsbaslik);
```

### ⚫ XSS — `woocontracts.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -172 +172 @@
+			// FIX: esc_html( $woocontracts1baslik )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses_post($woocontracts1baslik);
```

### ⚫ XSS — `woocontracts.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -174 +174 @@
+			// FIX: esc_html( $woocontracts1yaz )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses_post($woocontracts1yaz);
```

### ⚫ XSS — `woocontracts.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -179 +179 @@
+			// FIX: esc_html( $woocontracts2baslik )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses_post($woocontracts2baslik);
```

### ⚫ XSS — `woocontracts.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -181 +181 @@
+			// FIX: esc_html( $woocontracts2yaz )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses_post($woocontracts2yaz);
```

### ⚫ XSS — `woocontracts.php:186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -186 +186 @@
+			// FIX: esc_html( $woocontracts3baslik )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses_post($woocontracts3baslik);
```

### ⚫ XSS — `woocontracts.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -188 +188 @@
+			// FIX: esc_html( $woocontracts3yaz )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses_post($woocontracts3yaz);
```

### ⚫ XSS — `woocontracts.php:366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocontracts.php
+++ b/woocontracts.php
@@ -366 +366 @@
+		// FIX: esc_html( $woocontractsbaslik )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div id="sozlesmeler"><h2>' . wp_kses_post($woocontractsbaslik) . '</h2>';
```

---

```
======================================
Round Summary

Target:          sozlesmeler
Version:         2.7.0
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      11  FalsePositives(x-verified): 8
Root Cause:      update_option('woocontracts_baslik', $woocontractsbaslik);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
