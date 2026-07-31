# Vulnerability Scan Report — `mesmerize-companion` v1.6.173

- Generated: 2026-07-31 13:42:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e8632e10b7f5fef8d221be534e5c97d0e9bd079b54d6eb76cb8dcd9e5088b56c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `src/Notify/NotificationsManager.php:217` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Notify/NotificationsManager.php
+++ b/src/Notify/NotificationsManager.php
@@ -217 +217 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( static::DISMISSED_NOTIFICATIONS_OPTION, $dismissedNotifications );
```

---

```
======================================
Round Summary

Target:          mesmerize-companion
Version:         1.6.173
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( static::DISMISSED_NOTIFICATIONS_OPTION, $dismissedNotifications )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
