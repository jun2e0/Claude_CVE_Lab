# Vulnerability Scan Report — `share-button` v1.20

- Generated: 2026-07-17 08:49:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1d21478fc6a479b0a73146655af29b7757cdcde85917ec2b5b0e23f0b81d6b40`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `classes/class-collections.php:281` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/class-collections.php
+++ b/classes/class-collections.php
@@ -281 +281 @@
+ 		// FIX: json_decode($form) OR unserialize($form, ['allowed_classes' => false])
  		$form = maybe_unserialize($_POST['form']);
```

---

```
======================================
Round Summary

Target:          share-button
Version:         1.20
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $form = maybe_unserialize($_POST['form']);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
