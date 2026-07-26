# Vulnerability Scan Report — `shiptastic-integration-for-dhl` v4.2.1

- Generated: 2026-07-26 13:34:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `96fb116d90b9a1cfdf0182d43d20f086d329850e6e78f4d2b7bea747df8d7b47`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `src/Admin/Admin.php:113` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Admin.php
+++ b/src/Admin/Admin.php
@@ -113 +113 @@
+				// FIX: esc_html( $_GET['success'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="notice fade <?php echo ( isset( $_GET['success'] ) ? 'updated' : 'error' );  // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

## Cross-verified false positives

### ⚫ XSS — `src/Admin/Admin.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Admin.php
+++ b/src/Admin/Admin.php
@@ -114 +114 @@
+					// FIX: esc_html( $refresh_message )   /* or esc_attr / wp_kses_post depending on context */
 					<p><?php echo wp_kses_post( $refresh_message ); ?></p>
```

---

```
======================================
Round Summary

Target:          shiptastic-integration-for-dhl
Version:         4.2.1
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      <div class="notice fade <?php echo ( isset( $_GET['success'] ) ? 'updated' : 'er
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
