# Vulnerability Scan Report — `mailjet-for-wordpress` v6.2.0

- Generated: 2026-07-31 14:57:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b10e6fa1eaa140001ba12c13dbc7a3b0eba8e915ef32a0a61dd670b2cf60a336`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `src/includes/SettingsPages/IntegrationsSettings.php:602` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/includes/SettingsPages/IntegrationsSettings.php
+++ b/src/includes/SettingsPages/IntegrationsSettings.php
@@ -602 +602 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('mailjet_post_update_message', $response);
```

---

```
======================================
Round Summary

Target:          mailjet-for-wordpress
Version:         6.2.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option('mailjet_post_update_message', $response);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
