# Vulnerability Scan Report — `cart-for-woocommerce` v1.9.1.2

- Generated: 2026-07-27 07:10:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f12dd58d7054932d3a59dde04168cc94bf75039f6267571b2a88fa1dfc1470ae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/front.php:1141` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/front.php
+++ b/includes/front.php
@@ -1141 +1141 @@
+					// FIX: strip CR/LF and sanitize before header( $cookie_name )
 					setcookie( $cookie_name, '', time() - 3600, $_SERVER['REQUEST_URI'] );
```

### 🟠 HEADER_INJECTION — `includes/front.php:1144` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/front.php
+++ b/includes/front.php
@@ -1144 +1144 @@
+					// FIX: strip CR/LF and sanitize before header( $cookie_name )
 					setcookie( $cookie_name, '', time() - 3600, '/', $_SERVER['HTTP_HOST'] );
```

---

```
======================================
Round Summary

Target:          cart-for-woocommerce
Version:         1.9.1.2
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      setcookie( $cookie_name, '', time() - 3600, $_SERVER['REQUEST_URI'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
