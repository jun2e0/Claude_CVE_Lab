# Vulnerability Scan Report — `video-gallery-playlist` v2.4.2

- Generated: 2026-10-06 11:20:21Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `29bef1fb7f912c209000e36593176eb1514fb19983fa120476b10c4dd2cac947`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 RCE — `admin/wpgp-framework/classes/metabox-options.class.php:350` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/wpgp-framework/classes/metabox-options.class.php
+++ b/admin/wpgp-framework/classes/metabox-options.class.php
@@ -350 +350 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[ $field_id ] ) + allowlist
 $data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `admin/wpgp-framework/classes/metabox-options.class.php:361` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/wpgp-framework/classes/metabox-options.class.php
+++ b/admin/wpgp-framework/classes/metabox-options.class.php
@@ -361 +361 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpgp-framework/functions/actions.php:123` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpgp-import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wpgp_import_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/wpgp-framework/functions/actions.php:150` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpgp-reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wpgp_reset_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/wpgp-framework/classes/admin-options.class.php:228` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `runtime-decided call`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_save is [NO-GUARD | CRITICAL] with guard=wp_ajax_wpgp_ and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          video-gallery-playlist
Version:         2.4.2
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
