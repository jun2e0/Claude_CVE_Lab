# Vulnerability Scan Report — `wp-custom-admin-interface` v7.43

- Generated: 2026-07-24 08:15:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3f84f978f1a8eeb5ac0ac43b5ce5a1977dcac772fd734e7540ceb2d647e7daf8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ DESERIALIZE — `wp-custom-admin-interface.php:785` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-custom-admin-interface.php
+++ b/wp-custom-admin-interface.php
@@ -785 +785 @@
+        // FIX: json_decode($extractedSettings) OR unserialize($extractedSettings, ['allowed_classes' => false])
         $extractedSettings = unserialize($settings, array('allowed_classes' => false));
```

### ⚫ DESERIALIZE — `wp-custom-admin-interface.php:787` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-custom-admin-interface.php
+++ b/wp-custom-admin-interface.php
@@ -787 +787 @@
+        // FIX: json_decode($extractedSettings) OR unserialize($extractedSettings, ['allowed_classes' => false])
         $extractedSettings = unserialize(base64_decode($settings), array('allowed_classes' => false));
```

---

```
======================================
Round Summary

Target:          wp-custom-admin-interface
Version:         7.43
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
