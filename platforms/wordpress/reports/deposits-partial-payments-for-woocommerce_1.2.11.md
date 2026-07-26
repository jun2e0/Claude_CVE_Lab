# Vulnerability Scan Report — `deposits-partial-payments-for-woocommerce` v1.2.11

- Generated: 2026-07-26 04:29:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fac75f0a70b218b9b59722380fbce9ef96fba9c0d1813191b130e2d700413de5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `includes/class-awcdp-front-end.php:2593` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-awcdp-front-end.php
+++ b/includes/class-awcdp-front-end.php
@@ -2593 +2593 @@
+      // FIX: use an allowlist; validate_file($stream) and restrict to a known base dir
       $stream = file_get_contents('php://input');
```

### ⚫ XSS — `includes/compatibility/pixelyoursite.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/compatibility/pixelyoursite.php
+++ b/includes/compatibility/pixelyoursite.php
@@ -476 +476 @@
+                        // FIX: esc_html( $purchase_data )   /* or esc_attr / wp_kses_post depending on context */
                         var purchaseData = <?php echo json_encode($purchase_data); ?>;
```

---

```
======================================
Round Summary

Target:          deposits-partial-payments-for-woocommerce
Version:         1.2.11
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
