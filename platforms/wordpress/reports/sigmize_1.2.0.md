# Vulnerability Scan Report — `sigmize` v1.2.0

- Generated: 2026-08-27 23:40:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `09e3b201a1ef4fd1d5a9ff73c4a74fc8d456fcc9d2d9b4d6a7524c2cc399fc9c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/api/class-rest-controller.php:1041` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/api/class-rest-controller.php
+++ b/includes/api/class-rest-controller.php
@@ -1041 +1041 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('sigmize_manual_sdk_loading', (bool) $manual_sdk_loading);
```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-auth-manager.php:468` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=sigmize_connection_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-auth-manager.php:472` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=sigmize_workspace_uuid, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sigmize
Version:         1.2.0
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option('sigmize_manual_sdk_loading', (bool) $manual_sdk_loading);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
