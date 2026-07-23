# Vulnerability Scan Report — `customizer-reset-by-wpzoom` v2.2.0

- Generated: 2026-07-23 05:11:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `862c6caaa4f0f9fb10cfe582c07a01f3523fb8fa27b16681b21c05ddfa443b1f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ DESERIALIZE — `customizer-reset.php:782` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/customizer-reset.php
+++ b/customizer-reset.php
@@ -782 +782 @@
+		// FIX: json_decode($import_data) OR unserialize($import_data, ['allowed_classes' => false])
 		$import_data = @unserialize( $raw_data, array( 'allowed_classes' => false ) );
```

### ⚫ DESERIALIZE — `customizer-reset.php:792` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/customizer-reset.php
+++ b/customizer-reset.php
@@ -792 +792 @@
+		// FIX: json_decode($import_data) OR unserialize($import_data, ['allowed_classes' => false])
 		$import_data = @unserialize( $raw_data, array( 'allowed_classes' => false ) );
```

---

```
======================================
Round Summary

Target:          customizer-reset-by-wpzoom
Version:         2.2.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
