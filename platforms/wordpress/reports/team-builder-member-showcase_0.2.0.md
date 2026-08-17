# Vulnerability Scan Report — `team-builder-member-showcase` v0.2.0

- Generated: 2026-08-17 05:25:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3922975119c8c9f4ae9df5054cd75c7ecc63ddeba92112ae42dd928350564c55`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `team-builder-member-showcase.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/team-builder-member-showcase.php
+++ b/team-builder-member-showcase.php
@@ -452 +452 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo $this->tbms_ajax_plugin_add_member( intval( $_POST['slideId'] ) );
```

---

```
======================================
Round Summary

Target:          team-builder-member-showcase
Version:         0.2.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
