# Vulnerability Scan Report — `auto-tag-creator` v1.0.3

- Generated: 2026-08-17 09:52:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3c9c93ce1211697dbd00c0ea5ff5498678f6f3b9d35ffb25d293a1eb4bfc4edb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `admin/class-ec-auto-tag-creator-admin.php:144` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-ec-auto-tag-creator-admin.php
+++ b/admin/class-ec-auto-tag-creator-admin.php
@@ -144 +144 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ec_auto_tag_creator_setting', $save_setting );
```

---

```
======================================
Round Summary

Target:          auto-tag-creator
Version:         1.0.3
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option( 'ec_auto_tag_creator_setting', $save_setting );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
