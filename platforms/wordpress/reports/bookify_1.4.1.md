# Vulnerability Scan Report — `bookify` v1.4.1

- Generated: 2026-08-28 01:29:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `883920936c885e8f837c4cceb477f22009edf8e1332601ab81a5e0891253af8d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `Controllers/REST/Bookify_Appointments_Rest_API.php:366` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/Controllers/REST/Bookify_Appointments_Rest_API.php
+++ b/Controllers/REST/Bookify_Appointments_Rest_API.php
@@ -366 +366 @@
+// FIX: json_decode($apointment_data[$key]) OR unserialize($apointment_data[$key], ['allowed_classes' => false])
 $apointment_data[$key]['zoom_links'] = unserialize( $zoom_links );
```

---

```
======================================
Round Summary

Target:          bookify
Version:         1.4.1
Finding:         deserialize via unserialize
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $apointment_data[$key]['zoom_links'] = unserialize( $zoom_links );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
