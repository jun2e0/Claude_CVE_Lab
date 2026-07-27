# Vulnerability Scan Report — `vk-google-job-posting-manager` v1.3.1

- Generated: 2026-07-27 05:20:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d4a83bae436ebd71c42b75a50399c8fe3509d7af9934071b7dfbe16029348571`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 DESERIALIZE — `inc/custom-field-builder/package/custom-field-builder.php:256` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/custom-field-builder/package/custom-field-builder.php
+++ b/inc/custom-field-builder/package/custom-field-builder.php
@@ -256 +256 @@
+							// FIX: json_decode($field_value) OR unserialize($field_value, ['allowed_classes' => false])
 							$field_value = unserialize( get_post_meta( $post->ID, $key, true ) );
```

---

```
======================================
Round Summary

Target:          vk-google-job-posting-manager
Version:         1.3.1
Finding:         deserialize via unserialize
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $field_value = unserialize( get_post_meta( $post->ID, $key, true ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
