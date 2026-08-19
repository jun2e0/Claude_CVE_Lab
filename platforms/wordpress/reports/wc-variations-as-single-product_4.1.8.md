# Vulnerability Scan Report — `wc-variations-as-single-product` v4.1.8

- Generated: 2026-08-19 14:51:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3f96b12858bd72d24de40c86c39b0333818ce0ac7856c9fb3762f78ad6a59d3a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-woo-variations-as-single-product-insights.php:161` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_optin is [ANY-LOGGED-IN? | CRITICAL] with guard=insights_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-woo-variations-as-single-product-insights.php:174` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_optout is [ANY-LOGGED-IN? | CRITICAL] with guard=insights_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wc-variations-as-single-product
Version:         4.1.8
Finding:         broken_access_control via arbitrary option NAME
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( $this->plugin_prefix . '_insights_last_tracking_time', time() );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
