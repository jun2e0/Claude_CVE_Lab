# Vulnerability Scan Report — `wp-cafe` v3.0.16

- Generated: 2026-07-29 06:14:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `200e84effc6df17a0e7cbc8b2d362a06d69b10e9340b7934b7303ba83b4cc46f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 LFI — `core/products/controllers/product-category-controller.php:93` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/core/products/controllers/product-category-controller.php
+++ b/core/products/controllers/product-category-controller.php
@@ -93 +93 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         if ($request->get_param('include')) {
```

### 🟠 LFI — `core/products/controllers/product-category-controller.php:94` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/core/products/controllers/product-category-controller.php
+++ b/core/products/controllers/product-category-controller.php
@@ -94 +94 @@
+            // FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
             $args['include'] = $request->get_param('include');
```

### 🟠 LFI — `core/products/controllers/product-controller.php:89` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/core/products/controllers/product-controller.php
+++ b/core/products/controllers/product-controller.php
@@ -89 +89 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         if ($request->get_param('include')) {
```

### 🟠 LFI — `core/products/controllers/product-controller.php:90` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/core/products/controllers/product-controller.php
+++ b/core/products/controllers/product-controller.php
@@ -90 +90 @@
+            // FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
             $args['include'] = $request->get_param('include');
```

### 🟠 LFI — `core/products/labels/controllers/product-label-controller.php:100` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/core/products/labels/controllers/product-label-controller.php
+++ b/core/products/labels/controllers/product-label-controller.php
@@ -100 +100 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         if ( $request->get_param( 'include' ) ) {
```

### 🟠 LFI — `core/products/labels/controllers/product-label-controller.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/core/products/labels/controllers/product-label-controller.php
+++ b/core/products/labels/controllers/product-label-controller.php
@@ -101 +101 @@
+            // FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
             $args['include'] = $request->get_param( 'include' );
```

---

```
======================================
Round Summary

Target:          wp-cafe
Version:         3.0.16
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      if ($request->get_param('include')) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
