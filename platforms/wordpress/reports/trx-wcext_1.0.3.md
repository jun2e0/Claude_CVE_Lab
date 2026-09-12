# Vulnerability Scan Report — `trx-wcext` v1.0.3

- Generated: 2026-09-12 05:39:22Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a994bbfcb2ffcff57201dccde2802b7d3d06dd8eeddc1d6aa14af51c901e4b59`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🔵 LFI — `core/api/woocommerce/modules/woo-template/add-new.php:420` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/api/woocommerce/modules/woo-template/add-new.php
+++ b/core/api/woocommerce/modules/woo-template/add-new.php
@@ -420 +420 @@
+			// FIX: use an allowlist; validate_file($raw_include) and restrict to a known base dir
 			$raw_include = isset( $_POST['include'] ) ? (array) wp_unslash( $_POST['include'] ) : array();
```

### 🔵 LFI — `core/api/woocommerce/modules/woo-template/add-new.php:424` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/api/woocommerce/modules/woo-template/add-new.php
+++ b/core/api/woocommerce/modules/woo-template/add-new.php
@@ -424 +424 @@
+				// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 				$include = array_values( array_filter( array_map( 'absint', $raw_include ) ) );
```

### 🔵 LFI — `core/api/woocommerce/modules/woo-template/meta-box.php:234` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/api/woocommerce/modules/woo-template/meta-box.php
+++ b/core/api/woocommerce/modules/woo-template/meta-box.php
@@ -234 +234 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			$include = array_values( array_filter( array_map( 'absint', $raw_include ) ) );
```

### 🔶 PHP_OBJECT_INJECTION — `core/api/woocommerce/modules/swatches/swatches.php:273` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=trx_wcext_swatch_color, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/api/woocommerce/modules/woo-template/migration.php:420` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          trx-wcext
Version:         1.0.3
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $raw_include = isset( $_POST['include'] ) ? (array) wp_unslash( $_POST['include'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
