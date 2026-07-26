# Vulnerability Scan Report — `conekta-payment-gateway` v6.1.0

- Generated: 2026-07-26 05:48:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eb63e5ef98572f4136b59af88049b418094a459f36fb1ab875fe133069bddb25`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 7 |

## Cross-verified false positives

### ⚫ LFI — `conekta-rest-api.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/conekta-rest-api.php
+++ b/conekta-rest-api.php
@@ -53 +53 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json   = file_get_contents('php://input');
```

### ⚫ LFI — `conekta-rest-api.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/conekta-rest-api.php
+++ b/conekta-rest-api.php
@@ -170 +170 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json   = file_get_contents('php://input');
```

### ⚫ LFI — `conekta_bank_transfer_block_gateway.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/conekta_bank_transfer_block_gateway.php
+++ b/conekta_bank_transfer_block_gateway.php
@@ -87 +87 @@
+        // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
         $body = @file_get_contents('php://input');
```

### ⚫ LFI — `conekta_block_gateway.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/conekta_block_gateway.php
+++ b/conekta_block_gateway.php
@@ -101 +101 @@
+        // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
         $body = @file_get_contents('php://input');
```

### ⚫ LFI — `conekta_bnpl_block_gateway.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/conekta_bnpl_block_gateway.php
+++ b/conekta_bnpl_block_gateway.php
@@ -82 +82 @@
+        // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
         $body = @file_get_contents('php://input');
```

### ⚫ LFI — `conekta_cash_block_gateway.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/conekta_cash_block_gateway.php
+++ b/conekta_cash_block_gateway.php
@@ -95 +95 @@
+        // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
         $body = @file_get_contents('php://input');
```

### ⚫ LFI — `conekta_pay_by_bank_block_gateway.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/conekta_pay_by_bank_block_gateway.php
+++ b/conekta_pay_by_bank_block_gateway.php
@@ -86 +86 @@
+        // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
         $body = @file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          conekta-payment-gateway
Version:         6.1.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 7
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
