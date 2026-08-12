# Vulnerability Scan Report — `woocommerce-conversion-tracking` v2.1.5

- Generated: 2026-08-12 00:34:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4a22a1d1814c3fddd57c1f55a3a452419870999867cf856b4a1d072fe708de27`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |

## Findings (candidates / confirmed)

### 🔶 XSS — `includes/integration.php:212` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=cart)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/integration.php:216` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=checkout)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/integration.php:280` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=reg)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-conversion-tracking
Version:         2.1.5
Finding:         xss via echo
Status:          axis_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo $this->print_conversion_code( $this->get_option( 'cart' ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
