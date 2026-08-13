# Vulnerability Scan Report — `order-hours-scheduler-for-woocommerce` v4.3.24

- Generated: 2026-08-13 06:20:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ba74459d8021d684b934e73d7140e985fde66e577532697654ca02a2ab99c8cc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 9 |

## Findings (candidates / confirmed)

### ⚪ RCE — `includes/Aspect/Input.php:426` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -426 +426 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
         $data = call_user_func_array(array($this, 'saveBefore'), array($data, $key_name, $elem_id));
```

### ⚪ RCE — `includes/Aspect/Input.php:430` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -430 +430 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
             call_user_func_array(array('static', 'filter_array'), array(&$data));
```

### ⚪ RCE — `includes/Aspect/Input.php:431` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -431 +431 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
         $data = call_user_func_array(array($this, 'saveAfter'), array($data, $key_name, $elem_id));
```

### ⚪ RCE — `includes/Aspect/Input.php:439` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -439 +439 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
             call_user_func_array(array($this, 'saveBefore' . $name), array(&$data));
```

### ⚪ RCE — `includes/Aspect/Input.php:441` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -441 +441 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
             call_user_func_array($this->args['saveBefore'], array(&$data, $key_name, $elem_id));
```

### ⚪ RCE — `includes/Aspect/Input.php:450` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -450 +450 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
             call_user_func_array(array($this, 'saveAfter' . $name), array(&$data));
```

### ⚪ RCE — `includes/Aspect/Input.php:452` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Aspect/Input.php
+++ b/includes/Aspect/Input.php
@@ -452 +452 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
             call_user_func_array($this->args['saveAfter'], array(&$data, $key_name, $elem_id));
```

### ⚪ RCE — `includes/InputMinAndSec.php:73` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/InputMinAndSec.php
+++ b/includes/InputMinAndSec.php
@@ -73 +73 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 		$data     = call_user_func_array( array( $this, 'saveBefore' ), array( $data, $key_name, $elem_id ) );
```

### ⚪ RCE — `includes/InputMinAndSec.php:77` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/InputMinAndSec.php
+++ b/includes/InputMinAndSec.php
@@ -77 +77 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 		$data = call_user_func_array( array( $this, 'saveAfter' ), array( $data, $key_name, $elem_id ) );
```

---

```
======================================
Round Summary

Target:          order-hours-scheduler-for-woocommerce
Version:         4.3.24
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      $data = call_user_func_array(array($this, 'saveBefore'), array($data, $key_name,
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
