# Vulnerability Scan Report — `sureforms` v2.12.2

- Generated: 2026-07-23 01:38:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `056b13af6c7a766a50797c71210127513bc0854b0bdf1dab2976a8de97837e4b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 RCE — `inc/lib/bsf-analytics/class-bsf-analytics-events.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/lib/bsf-analytics/class-bsf-analytics-events.php
+++ b/inc/lib/bsf-analytics/class-bsf-analytics-events.php
@@ -232 +232 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func( $this->option_resolver['update'], $key, $value );
```

## Cross-verified false positives

### ⚫ LFI — `inc/payments/stripe/stripe-webhook.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/payments/stripe/stripe-webhook.php
+++ b/inc/payments/stripe/stripe-webhook.php
@@ -101 +101 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = file_get_contents( 'php://input' );
```

### ⚫ LFI — `inc/payments/stripe/stripe-webhook.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/payments/stripe/stripe-webhook.php
+++ b/inc/payments/stripe/stripe-webhook.php
@@ -141 +141 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = file_get_contents( 'php://input' );
```

### ⚫ LFI — `inc/payments/stripe/stripe-webhook.php:225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/payments/stripe/stripe-webhook.php
+++ b/inc/payments/stripe/stripe-webhook.php
@@ -225 +225 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = file_get_contents( 'php://input' );
```

### ⚫ LFI — `inc/payments/stripe/stripe-webhook.php:255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/payments/stripe/stripe-webhook.php
+++ b/inc/payments/stripe/stripe-webhook.php
@@ -255 +255 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          sureforms
Version:         2.12.2
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 4
Root Cause:      call_user_func( $this->option_resolver['update'], $key, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
