# Vulnerability Scan Report — `corvuspay-woocommerce-integration` v2.7.6

- Generated: 2026-07-25 05:26:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e05002ff746ee6496227c091e55cfb15db0d1a5326b8fda5d17e321a8728eb97`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/class-wc-gateway-corvuspay.php:1396` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-corvuspay.php
+++ b/includes/class-wc-gateway-corvuspay.php
@@ -1396 +1396 @@
+				// FIX: use an allowlist; validate_file($_FILES[ $parameter ]) and restrict to a known base dir
 				if ( openssl_pkcs12_read( file_get_contents( $_FILES[ $parameter ]['tmp_name'] ), $pem_array, $_POST[ "{$parameter}_password" ] ) ) {
```

### 🟠 PATH_TRAVERSAL — `includes/class-wc-gateway-corvuspay.php:1423` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-corvuspay.php
+++ b/includes/class-wc-gateway-corvuspay.php
@@ -1423 +1423 @@
+				// FIX: sanitize_file_name( basename( $_FILES[ $parameter ] ) ) + base-dir containment check
 				unlink( $_FILES[ $parameter ]['tmp_name'] );
```

---

```
======================================
Round Summary

Target:          corvuspay-woocommerce-integration
Version:         2.7.6
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if ( openssl_pkcs12_read( file_get_contents( $_FILES[ $parameter ]['tmp_name'] )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
