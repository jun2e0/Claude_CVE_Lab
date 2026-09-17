# Vulnerability Scan Report — `media-bridge-for-etch` v2.2.3

- Generated: 2026-09-17 23:13:39Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b3155d874bbb0d25d5bf5ce2202af9fba76539763da4b82dde94ab8155f19bf6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/class-network-admin.php:54` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/includes/class-network-admin.php
+++ b/includes/class-network-admin.php
@@ -54 +54 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option( 'uplink_mbe_network_settings', self::sanitize( $input ) );
```

---

```
======================================
Round Summary

Target:          media-bridge-for-etch
Version:         2.2.3
Finding:         options_write via update_site_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_site_option( 'uplink_mbe_network_settings', self::sanitize( $input ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
