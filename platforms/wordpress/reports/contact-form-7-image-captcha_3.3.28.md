# Vulnerability Scan Report — `contact-form-7-image-captcha` v3.3.28

- Generated: 2026-07-31 05:56:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc4490ed3f32438e0b7949217d94f8ab8fbb476880de7c7f53a5507715a4f1da`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `includes/module-wpforms.php:38` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb_delete with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/includes/module-wpforms.php
+++ b/includes/module-wpforms.php
@@ -38 +38 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         $wpdb->delete(ai1ic_table_name_dup(), array('ai1ic_key' => $kc_key));
```

---

```
======================================
Round Summary

Target:          contact-form-7-image-captcha
Version:         3.3.28
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $wpdb->delete(ai1ic_table_name_dup(), array('ai1ic_key' => $kc_key));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
