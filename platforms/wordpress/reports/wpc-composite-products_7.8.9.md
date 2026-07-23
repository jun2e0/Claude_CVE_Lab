# Vulnerability Scan Report — `wpc-composite-products` v7.8.9

- Generated: 2026-07-23 13:34:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `febe894bf22843517592d723e9d1bf558076a8fed9099c1c7a21669532392b5c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/class-backend.php:1892` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/class-backend.php
+++ b/includes/class-backend.php
@@ -1892 +1892 @@
+// FIX: use an allowlist; validate_file($pricing) and restrict to a known base dir
 <option value="include" <?php selected( $pricing, 'include' ); ?>>
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-backend.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-backend.php
+++ b/includes/class-backend.php
@@ -240 +240 @@
+                                                        // FIX: esc_html( $t )   /* or esc_attr / wp_kses_post depending on context */
                                                         echo '<option value="' . esc_attr( $t ) . '" selected>' . esc_html( $term->name ) . '</option>';
```

---

```
======================================
Round Summary

Target:          wpc-composite-products
Version:         7.8.9
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      <option value="include" <?php selected( $pricing, 'include' ); ?>>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
