# Vulnerability Scan Report — `print-google-cloud-print-gcp-woocommerce` v4.9.2

- Generated: 2026-07-27 05:42:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `51d665c0337369f9a2fe37ebe290d2f8c1254dfa3cd3b7c67173165180134d0d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 7 |

## Findings (candidates / confirmed)

### 🔵 XSS — `includes/Admin.php:126` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin.php
+++ b/includes/Admin.php
@@ -126 +126 @@
+			// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 			echo Document::generatePrint($order, $location->getData());
```

### ⚪ RCE — `includes/Aspect/Input.php:366` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -366 +366 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
         $data = call_user_func_array(array($this, 'saveBefore'), array($data, $key_name, $elem_id));
```

### ⚪ RCE — `includes/Aspect/Input.php:370` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -370 +370 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
             call_user_func_array(array('static', 'filter_array'), array(&$data));
```

### ⚪ RCE — `includes/Aspect/Input.php:371` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -371 +371 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
         $data = call_user_func_array(array($this, 'saveAfter'), array($data, $key_name, $elem_id));
```

### ⚪ RCE — `includes/Aspect/Input.php:379` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -379 +379 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
             call_user_func_array(array($this, 'saveBefore' . $name), array(&$data));
```

### ⚪ RCE — `includes/Aspect/Input.php:381` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -381 +381 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
             call_user_func_array($this->args['saveBefore'], array(&$data, $key_name, $elem_id));
```

### ⚪ RCE — `includes/Aspect/Input.php:390` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -390 +390 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
             call_user_func_array(array($this, 'saveAfter' . $name), array(&$data));
```

### ⚪ RCE — `includes/Aspect/Input.php:392` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -392 +392 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
             call_user_func_array($this->args['saveAfter'], array(&$data, $key_name, $elem_id));
```

---

```
======================================
Round Summary

Target:          print-google-cloud-print-gcp-woocommerce
Version:         4.9.2
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      echo Document::generatePrint($order, $location->getData());
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
