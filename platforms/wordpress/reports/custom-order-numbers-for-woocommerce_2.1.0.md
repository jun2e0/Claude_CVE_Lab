# Vulnerability Scan Report — `custom-order-numbers-for-woocommerce` v2.1.0

- Generated: 2026-08-18 11:16:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a147462a4bf19e09e9135c1c32be6176cf444eaa811bfdcf8dac88c5cc51f718`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php:235` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php
+++ b/includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php
@@ -235 +235 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $this->plugin_short_name . '_allow_tracking', isset( $_GET[ $this->plugin_short_name . '_tracker_optin' ] ) ? 'yes' : 'no' ); // phpcs:ignore
```

### 🔶 PHP_OBJECT_INJECTION — `includes/tyche/components/plugin-tracking/class-tyche-plugin-tracking.php:235` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_allow_tracking, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          custom-order-numbers-for-woocommerce
Version:         2.1.0
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( $this->plugin_short_name . '_allow_tracking', isset( $_GET[ $this
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
