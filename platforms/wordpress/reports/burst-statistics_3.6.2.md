# Vulnerability Scan Report — `burst-statistics` v3.6.2

- Generated: 2026-07-24 15:56:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b53db02027a8a59dcf586c2ac1a99fc4abfc97bb63010b306de404c8a0beb646`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/Frontend/class-frontend.php:312` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/Frontend/class-frontend.php
+++ b/includes/Frontend/class-frontend.php
@@ -312 +312 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 $this::error_log( "Burst tracking error: status=$status, error=$error, data=" . print_r( $data, true ) );
```

### 🟢 XSS — `includes/Traits/trait-helper.php:245` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/Traits/trait-helper.php
+++ b/includes/Traits/trait-helper.php
@@ -245 +245 @@
+// FIX: esc_html( $before_text )   /* or esc_attr / wp_kses_post depending on context */
 error_log( $before_text . print_r( $message, true ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/class-review.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/Admin/App/rest-api-optimizer/optimization-code.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Admin/App/rest-api-optimizer/optimization-code.php
+++ b/includes/Admin/App/rest-api-optimizer/optimization-code.php
@@ -163 +163 @@
+				// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 				$raw = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/Admin/Share/Services/class-share-routing.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Share/Services/class-share-routing.php
+++ b/includes/Admin/Share/Services/class-share-routing.php
@@ -244 +244 @@
+			// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 			$input = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/Frontend/Tracking/class-tracking.php:309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Frontend/Tracking/class-tracking.php
+++ b/includes/Frontend/Tracking/class-tracking.php
@@ -309 +309 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = (string) file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/Frontend/class-mainwp-proxy.php:341` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Frontend/class-mainwp-proxy.php
+++ b/includes/Frontend/class-mainwp-proxy.php
@@ -341 +341 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/TeamUpdraft/Onboarding/class-onboarding.php:311` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/TeamUpdraft/Onboarding/class-onboarding.php
+++ b/includes/TeamUpdraft/Onboarding/class-onboarding.php
@@ -311 +311 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `includes/TeamUpdraft/Other_Plugins/class-other-plugins.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/TeamUpdraft/Other_Plugins/class-other-plugins.php
+++ b/includes/TeamUpdraft/Other_Plugins/class-other-plugins.php
@@ -84 +84 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `includes/Admin/App/class-app.php:491` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/App/class-app.php
+++ b/includes/Admin/App/class-app.php
@@ -491 +491 @@
+		// FIX: use an allowlist; validate_file($request_data) and restrict to a known base dir
 		$request_data = json_decode( file_get_contents( 'php://input' ), true );
```

---

```
======================================
Round Summary

Target:          burst-statistics
Version:         3.6.2
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 7
Root Cause:      $this::error_log( "Burst tracking error: status=$status, error=$error, data=" . 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
