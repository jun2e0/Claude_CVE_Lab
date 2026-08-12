# Vulnerability Scan Report — `woocommerce-quickpay` v8.0.3

- Generated: 2026-08-12 02:27:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `966350bb0e968342e01cc1e9473c5b710da360dd4e6ae57318dd1c00adf6f79a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `src/Admin/Controllers/PluginController.php:23` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `src/WooCommerce/Callbacks/WcApiCallbackEndpoint.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/WooCommerce/Callbacks/WcApiCallbackEndpoint.php
+++ b/src/WooCommerce/Callbacks/WcApiCallbackEndpoint.php
@@ -35 +35 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          woocommerce-quickpay
Version:         8.0.3
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      set_transient( $transient_name, $upgrade_notice, DAY_IN_SECONDS );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
