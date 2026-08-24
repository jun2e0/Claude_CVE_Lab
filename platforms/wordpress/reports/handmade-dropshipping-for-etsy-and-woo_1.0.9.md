# Vulnerability Scan Report — `handmade-dropshipping-for-etsy-and-woo` v1.0.9

- Generated: 2026-08-24 08:05:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4297eec20e571c53b53e1476e25b4587320b2b486ecaf930c5eda7bfe5342807`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/log.php:107` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/log.php
+++ b/admin/log.php
@@ -107 +107 @@
+// FIX: use an allowlist; validate_file($viewed_log) and restrict to a known base dir
 <pre><?php echo esc_html( file_get_contents( WC_LOG_DIR . $viewed_log ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents ?></pre>
```

### 🟡 LFI — `admin/log.php:163` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/log.php
+++ b/admin/log.php
@@ -163 +163 @@
+// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 fputs( $fh, file_get_contents( $file ) );// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.WP.AlternativeFunctions.file_system_operations_fputs
```

---

```
======================================
Round Summary

Target:          handmade-dropshipping-for-etsy-and-woo
Version:         1.0.9
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <pre><?php echo esc_html( file_get_contents( WC_LOG_DIR . $viewed_log ) ); // ph
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
