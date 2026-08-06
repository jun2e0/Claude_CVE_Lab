# Vulnerability Scan Report — `xserver-migrator` v1.6.6

- Generated: 2026-08-06 07:50:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2706449fe336691205f5c05a71854a71c298a85c98eb38692757f50071fe9e74`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `packages/class-xserver-migrator-admin.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/class-xserver-migrator-admin.php
+++ b/packages/class-xserver-migrator-admin.php
@@ -32 +32 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<meta name="xserver-migrator-nonce" content="' . wp_create_nonce( esc_attr( $_GET['page'] ) ) . '">' . "\n";
```

---

```
======================================
Round Summary

Target:          xserver-migrator
Version:         1.6.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
