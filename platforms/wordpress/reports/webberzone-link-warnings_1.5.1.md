# Vulnerability Scan Report — `webberzone-link-warnings` v1.5.1

- Generated: 2026-08-24 07:27:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6568b8a7564eb691a4ae2337593c8b7f7bf91186f50697f4c84cea3b4e06c370`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/admin/settings/class-metabox-api.php:200` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-metabox-api.php
+++ b/includes/admin/settings/class-metabox-api.php
@@ -200 +200 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $post_meta[ $id ] ) + allowlist
 $post_meta[ $id ]  = call_user_func( $sanitize_callback, $value );
```

---

```
======================================
Round Summary

Target:          webberzone-link-warnings
Version:         1.5.1
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $post_meta[ $id ]  = call_user_func( $sanitize_callback, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
