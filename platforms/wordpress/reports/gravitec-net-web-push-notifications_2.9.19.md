# Vulnerability Scan Report — `gravitec-net-web-push-notifications` v2.9.19

- Generated: 2026-09-07 13:59:34Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f812477284c59fcc5b29472108157de18d4cc411fa5421ab417fbf51bc0c9f48`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `admin/class-gravitecnet-admin.php:667` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb_delete with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/admin/class-gravitecnet-admin.php
+++ b/admin/class-gravitecnet-admin.php
@@ -667 +667 @@
+			// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 			$wpdb->delete($wpdb->prefix . "gravitecnet_abandoned_cart", array('regID' => sanitize_text_field($_COOKIE['gravitecnet_regID'])), array('%s') );
```

---

```
======================================
Round Summary

Target:          gravitec-net-web-push-notifications
Version:         2.9.19
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $wpdb->delete($wpdb->prefix . "gravitecnet_abandoned_cart", array('regID' => san
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
