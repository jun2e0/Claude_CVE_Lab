# Vulnerability Scan Report — `bayarcash-wc` v4.4.1

- Generated: 2026-07-30 00:40:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `acc253eea2b090e485cc98dd0b0cbc4ad9a11c2f66a5aea9118f1c3304602cf1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/src/Gateway/DirectDebitGateway.php:844` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/src/Gateway/DirectDebitGateway.php
+++ b/includes/src/Gateway/DirectDebitGateway.php
@@ -844 +844 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->log('Response data: ' . print_r($response_data, true));
```

## Cross-verified false positives

### ⚫ LFI — `includes/src/Gateway/DirectDebitGateway.php:573` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/src/Gateway/DirectDebitGateway.php
+++ b/includes/src/Gateway/DirectDebitGateway.php
@@ -573 +573 @@
+		// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 		$json_data = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          bayarcash-wc
Version:         4.4.1
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $this->log('Response data: ' . print_r($response_data, true));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
