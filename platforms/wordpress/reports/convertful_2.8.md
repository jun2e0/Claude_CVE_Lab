# Vulnerability Scan Report — `convertful` v2.8

- Generated: 2026-09-30 22:34:45Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `683c0d9ff54522c427788cd5f03fa2a578e299e6662dcd24d8d6fc6ddf0a201b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🧭 sweep_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🧭 BROKEN_ACCESS_CONTROL — `convertful.php:155` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST convertful/v2 /complete_authorization/ -> conv_complete_authorization`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST convertful/v2 /complete_authorization/ reaches conv_complete_authorization() with NO authorization guard, and that path touches conv_check_access() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `functions\woocommerce.php:69` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST convertful/v2 /add_woo_coupon/ -> add_woo_coupon`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST convertful/v2 /add_woo_coupon/ reaches add_woo_coupon() with NO authorization guard, and that path touches conv_check_access() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ BROKEN_ACCESS_CONTROL — `convertful.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `REST convertful/v2 /get_info/ -> conv_get_info`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). engine8 sweep: entry point REST convertful/v2 /get_info/ reaches conv_get_info() with NO authorization guard, and that path touches conv_check_access() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          convertful
Version:         2.8
Finding:         broken_access_control via REST convertful/v2 /complete_authorization/ -> conv_complete_authorization
Status:          sweep_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
