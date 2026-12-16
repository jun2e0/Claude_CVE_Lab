# Vulnerability Scan Report — `pdf-catalog-woocommerce` v3.0

- Generated: 2026-12-16 22:32:20Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7024ad8d80b13df32f4e0d9932a951825440ef102a4e69579f0ceeaca2b1a726`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `includes/GMWCP_API.php:49` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler GMWCP_save_multiple_settings is [ANY-LOGGED-IN? | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/GMWCP_API.php:98` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler GMWCP_save_custom_field is [ANY-LOGGED-IN? | HIGH] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/GMWCP_API.php:158` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler GMWCP_delete_custom_field is [ANY-LOGGED-IN? | HIGH] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pdf-catalog-woocommerce
Version:         3.0
Finding:         broken_access_control via arbitrary option NAME
Status:          axis_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $result = update_option($option_name, $option_value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
