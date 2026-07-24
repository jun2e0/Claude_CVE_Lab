# Vulnerability Scan Report — `woocommerce-checkout-manager` v7.9.5

- Generated: 2026-07-24 12:22:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d4b480391515f7cff170d910c1c9ce6cad7b45a29827bfde440709671d02dd42`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `lib/class-backend.php:43` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/class-backend.php
+++ b/lib/class-backend.php
@@ -43 +43 @@
+			// FIX: use an allowlist; validate_file($include_ids) and restrict to a known base dir
 			$include_ids  = ! empty( $_GET['include'] ) ? array_map( 'absint', (array) wp_unslash( $_GET['include'] ) ) : array();
```

## Cross-verified false positives

### ⚫ XSS — `lib/view/backend/pages/parts/header.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/view/backend/pages/parts/header.php
+++ b/lib/view/backend/pages/parts/header.php
@@ -42 +42 @@
+			// FIX: esc_html( $tab[2] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( admin_url( 'admin.php?page=' . esc_attr( $tab[2] ) ) ); ?>" class="nav-tab<?php echo esc_attr( isset( $_GET['page'] ) && $_GET['page'] == $tab[2] ) ? ' nav-tab-active' : ''; ?>"><?php echo esc_html( $tab[0] ); ?></a>
```

---

```
======================================
Round Summary

Target:          woocommerce-checkout-manager
Version:         7.9.5
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $include_ids  = ! empty( $_GET['include'] ) ? array_map( 'absint', (array) wp_un
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
