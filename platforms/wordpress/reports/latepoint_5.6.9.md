# Vulnerability Scan Report — `latepoint` v5.6.9

- Generated: 2026-07-30 08:30:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `08324b964cff9d2b82bcb6aba894cf8aac1f1fc6c18612aa21e8ea1b30c73f7d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 6 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `lib/controllers/paypal_connect_controller.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/controllers/paypal_connect_controller.php
+++ b/lib/controllers/paypal_connect_controller.php
@@ -156 +156 @@
+			// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 			$payload = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `lib/controllers/paypal_connect_controller.php:344` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/controllers/paypal_connect_controller.php
+++ b/lib/controllers/paypal_connect_controller.php
@@ -344 +344 @@
+			// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 			$payload = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `lib/controllers/razorpay_connect_controller.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/controllers/razorpay_connect_controller.php
+++ b/lib/controllers/razorpay_connect_controller.php
@@ -163 +163 @@
+			// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 			$payload = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `lib/controllers/razorpay_connect_controller.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/controllers/razorpay_connect_controller.php
+++ b/lib/controllers/razorpay_connect_controller.php
@@ -314 +314 @@
+			// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 			$payload = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `lib/controllers/stripe_connect_controller.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/controllers/stripe_connect_controller.php
+++ b/lib/controllers/stripe_connect_controller.php
@@ -77 +77 @@
+			// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 			$payload = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `lib/controllers/stripe_connect_controller.php:226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/controllers/stripe_connect_controller.php
+++ b/lib/controllers/stripe_connect_controller.php
@@ -226 +226 @@
+			// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 			$payload = @file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          latepoint
Version:         5.6.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 6
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
