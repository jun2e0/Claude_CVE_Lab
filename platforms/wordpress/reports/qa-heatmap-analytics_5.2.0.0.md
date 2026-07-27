# Vulnerability Scan Report — `qa-heatmap-analytics` v5.2.0.0

- Generated: 2026-07-27 01:58:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e167ad03a4cd9fac5286333ed609921d72ab22ce264491bc87943b40499b8948`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `class-qahm-admin-page-config.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qahm_ajax_save_plugin_config`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_plugin_config() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class-qahm-admin-page-config.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qahm_ajax_save_measurement_config`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_measurement_config() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          qa-heatmap-analytics
Version:         5.2.0.0
Finding:         broken_access_control via authed-ajax:qahm_ajax_save_plugin_config
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_qahm_ajax_save_plugin_config -> ajax_save_plugin_config()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
