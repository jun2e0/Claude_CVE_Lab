# Vulnerability Scan Report — `kaya-qr-code-generator` v1.6.0

- Generated: 2026-07-23 07:44:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `98f782e83e83532be60495d3debf74cf26a1cd18d8ecc3c3260e7b253f4db554`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ DESERIALIZE — `lib/class.crud_qrcode_generator.php:277` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/class.crud_qrcode_generator.php
+++ b/lib/class.crud_qrcode_generator.php
@@ -277 +277 @@
+				// FIX: json_decode($data_attributes) OR unserialize($data_attributes, ['allowed_classes' => false])
 				$data_attributes = stripslashes_deep(unserialize(base64_decode($kayaQRCodeGenerator)));
```

---

```
======================================
Round Summary

Target:          kaya-qr-code-generator
Version:         1.6.0
Finding:         deserialize via unserialize
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $data_attributes = stripslashes_deep(unserialize(base64_decode($kayaQRCodeGenera
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
