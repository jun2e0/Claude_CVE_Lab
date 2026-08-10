# Vulnerability Scan Report — `aaa-option-optimizer` v1.6.1

- Generated: 2026-08-10 22:34:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `01a61621b10633f14a84d9ec32c0054fbaa5fae64bda8e0e4b3c88f789d02d76`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `src/class-rest.php:684` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler delete_options is [ANY-LOGGED-IN? | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/class-rest.php:703` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler set_autoload_options is [ANY-LOGGED-IN? | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          aaa-option-optimizer
Version:         1.6.1
Finding:         broken_access_control via arbitrary option NAME
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      delete_option( $option_name );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
