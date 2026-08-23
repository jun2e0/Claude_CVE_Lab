# Vulnerability Scan Report — `depart-deposit-and-part-payment-for-woo` v1.0.10

- Generated: 2026-08-23 03:00:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1744f66e74adb8ed92dd1267e4873ad690f3c9e5f6bbb75096c247056fa93a72`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/deposit-front-end.php:93` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ppc-create-order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax depart_modify_cart_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `inc/deposit-front-end.php:1426` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/deposit-front-end.php
+++ b/inc/deposit-front-end.php
@@ -1426 +1426 @@
+		// FIX: use an allowlist; validate_file($stream) and restrict to a known base dir
 		$stream = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          depart-deposit-and-part-payment-for-woo
Version:         1.0.10
Finding:         broken_access_control via authed-ajax:ppc-create-order
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_ppc-create-order -> depart_modify_cart_data()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
