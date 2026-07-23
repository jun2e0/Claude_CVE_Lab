# Vulnerability Scan Report — `easy-pricing-tables` v4.1.2

- Generated: 2026-07-23 09:15:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0ad31ff7f2e35919d290dab224e7ac413199b3c197ca12450a39fa51cf2dabe6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/ept-block.php:370` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ept-block.php
+++ b/includes/ept-block.php
@@ -370 +370 @@
+	// FIX: esc_html( $add_new )   /* or esc_attr / wp_kses_post depending on context */
 	<div class="fca-ept-modal" <?php echo $add_new ? 'style="display:block;"' : '' ?> >
```

---

```
======================================
Round Summary

Target:          easy-pricing-tables
Version:         4.1.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <div class="fca-ept-modal" <?php echo $add_new ? 'style="display:block;"' : '' ?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
