# Vulnerability Scan Report — `perfect-woocommerce-brands` v3.6.16

- Generated: 2026-10-16 09:30:00Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6580003c14bbd0e8384263cef3a34bfa61c4baeb277e2c9d5c83ba0d4bfd833e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `lib/admin/class-system-status.php:17` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/admin/class-system-status.php
+++ b/lib/admin/class-system-status.php
@@ -17 +17 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 print_r(
```

### 🔵 LFI — `lib/admin/class-brands-exporter.php:75` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/admin/class-brands-exporter.php
+++ b/lib/admin/class-brands-exporter.php
@@ -75 +75 @@
+			// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 			$file_content = json_decode( file_get_contents( $file['tmp_name'] ), true );
```

---

```
======================================
Round Summary

Target:          perfect-woocommerce-brands
Version:         3.6.16
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      print_r(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
