# Vulnerability Scan Report — `elegro-payment` v1.0.0

- Generated: 2026-08-05 06:35:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `28c902ef5201bf635b45003c4d6cd3b052964c200370a0b9053326abdd73ee0a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 AUTH_BYPASS — `elegro-payment.php:206` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from REQUEST in init_Elegro_Payment - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `elegro-payment.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/elegro-payment.php
+++ b/elegro-payment.php
@@ -211 +211 @@
+            // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
             $request = json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          elegro-payment
Version:         1.0.0
Finding:         auth_bypass via secret compared with != not hash_equals
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      if ($private_api_key_client !== $requestHeaders[AUTHHEADER]) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
