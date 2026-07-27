# Vulnerability Scan Report — `tamara-checkout` v1.9.9.20

- Generated: 2026-07-27 13:22:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0bdbf07d3a3b335ac28595de046419b7a7a5dad36195b59a2bf0743d86c693ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `src/Services/WCTamaraGateway.php:513` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/Services/WCTamaraGateway.php
+++ b/src/Services/WCTamaraGateway.php
@@ -513 +513 @@
+// FIX: esc_html( $checkoutResponse )   /* or esc_attr / wp_kses_post depending on context */
 TamaraCheckout::getInstance()->logMessage(sprintf("Tamara Checkout Session Response Data: %s", print_r($checkoutResponse, true)));
```

## Cross-verified false positives

### ⚫ LFI — `src/Dependencies/Symfony/Component/HttpFoundation/Request.php:1544` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/src/Dependencies/Symfony/Component/HttpFoundation/Request.php
+++ b/src/Dependencies/Symfony/Component/HttpFoundation/Request.php
@@ -1544 +1544 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             return fopen('php://input', 'r');
```

### ⚫ LFI — `src/Dependencies/Symfony/Component/HttpFoundation/Request.php:1554` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Dependencies/Symfony/Component/HttpFoundation/Request.php
+++ b/src/Dependencies/Symfony/Component/HttpFoundation/Request.php
@@ -1554 +1554 @@
+            // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
             $this->content = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          tamara-checkout
Version:         1.9.9.20
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      TamaraCheckout::getInstance()->logMessage(sprintf("Tamara Checkout Session Respo
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
