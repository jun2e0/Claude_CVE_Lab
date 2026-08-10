# Vulnerability Scan Report — `better-admin-bar` v4.1.4

- Generated: 2026-08-10 04:18:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `76e63ef7446e27287ceeed2d0d51b6793d766a8b1913acba078410afc190dd9f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `helpers/class-import.php:57` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/helpers/class-import.php
+++ b/helpers/class-import.php
@@ -57 +57 @@
+// FIX: use an allowlist; validate_file($imports) and restrict to a known base dir
 $imports = file_get_contents( $tmp_file, true );
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-setup.php:98` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sc_discount_notice_dismissal`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_discount_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `ajax/class-change-widget-settings.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax is [NO-GUARD | HIGH] with guard=wp_ajax_swift_control_change_widget_settings,wp_ajax_swift_control_change_widgets_order,wp_ajax_swift_control_save_general_settings,wp_ajax_swift_control_save_position and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          better-admin-bar
Version:         4.1.4
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $imports = file_get_contents( $tmp_file, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
