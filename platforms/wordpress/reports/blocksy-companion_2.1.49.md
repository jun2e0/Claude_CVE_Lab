# Vulnerability Scan Report — `blocksy-companion` v2.1.49

- Generated: 2026-07-23 02:26:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b0963549009d144fb5ff1e0bcdd41bdc99d16bc3a0b3752f456104b648f2ddc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟠 XSS — `framework/features/demo-install/wp-importer.php:527` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/framework/features/demo-install/wp-importer.php
+++ b/framework/features/demo-install/wp-importer.php
@@ -527 +527 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . $user_id->get_error_message();
```

## Cross-verified false positives

### ⚫ LFI — `framework/extensions/product-reviews/extension.php:743` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/framework/extensions/product-reviews/extension.php
+++ b/framework/extensions/product-reviews/extension.php
@@ -743 +743 @@
+			// FIX: use an allowlist; validate_file($maybe_input) and restrict to a known base dir
 			$maybe_input = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `framework/features/demo-install/install-finish.php:357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/framework/features/demo-install/install-finish.php
+++ b/framework/features/demo-install/install-finish.php
@@ -357 +357 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `framework/features/demo-install/install-finish.php:542` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/framework/features/demo-install/install-finish.php
+++ b/framework/features/demo-install/install-finish.php
@@ -542 +542 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `framework/features/demo-install/install-finish.php:596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/framework/features/demo-install/install-finish.php
+++ b/framework/features/demo-install/install-finish.php
@@ -596 +596 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `framework/features/header.php:502` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/framework/features/header.php
+++ b/framework/features/header.php
@@ -502 +502 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `framework/features/blocks/breadcrumbs/block.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/framework/features/blocks/breadcrumbs/block.php
+++ b/framework/features/blocks/breadcrumbs/block.php
@@ -26 +26 @@
+				// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 				$data = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `framework/features/blocks/dynamic-data/includes/api.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/framework/features/blocks/dynamic-data/includes/api.php
+++ b/framework/features/blocks/dynamic-data/includes/api.php
@@ -64 +64 @@
+				// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 				$data = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `framework/features/blocks/dynamic-data/includes/api.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/framework/features/blocks/dynamic-data/includes/api.php
+++ b/framework/features/blocks/dynamic-data/includes/api.php
@@ -85 +85 @@
+				// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 				$data = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `framework/features/blocks/query/block.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/framework/features/blocks/query/block.php
+++ b/framework/features/blocks/query/block.php
@@ -24 +24 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `framework/features/blocks/tax-query/block.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/framework/features/blocks/tax-query/block.php
+++ b/framework/features/blocks/tax-query/block.php
@@ -22 +22 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `framework/features/customizer-options-manager.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/framework/features/customizer-options-manager.php
+++ b/framework/features/customizer-options-manager.php
@@ -59 +59 @@
+				// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 				file_get_contents('php://input'),
```

### ⚫ LFI — `framework/features/demo-install/content-installer.php:302` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/framework/features/demo-install/content-installer.php
+++ b/framework/features/demo-install/content-installer.php
@@ -302 +302 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `framework/includes/extensions-manager-api.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/framework/includes/extensions-manager-api.php
+++ b/framework/includes/extensions-manager-api.php
@@ -42 +42 @@
+		// FIX: use an allowlist; validate_file($maybe_input) and restrict to a known base dir
 		$maybe_input = json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          blocksy-companion
Version:         2.1.49
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 13
Root Cause:      echo ' ' . $user_id->get_error_message();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
