# Vulnerability Scan Report — `mabel-shoppable-images-lite` v1.3.1

- Generated: 2026-07-29 01:57:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f24275447c45aa89eab94f82465a38d3b8602b0d3818734614228a8ca6d84944`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `code/controllers/class-admin-controller.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/code/controllers/class-admin-controller.php
+++ b/code/controllers/class-admin-controller.php
@@ -72 +72 @@
+                // FIX: use an allowlist; validate_file($_GET['ids']) and restrict to a known base dir
                 'include'   => array_map( 'intval', explode(',',sanitize_text_field(wp_unslash($_GET['ids']))) )
```

### ⚫ XSS — `code/controllers/class-admin-controller.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/code/controllers/class-admin-controller.php
+++ b/code/controllers/class-admin-controller.php
@@ -99 +99 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode( $this->get_wc_product( sanitize_text_field( wp_unslash( $_GET['id'] ) ) ) );
```

---

```
======================================
Round Summary

Target:          mabel-shoppable-images-lite
Version:         1.3.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
