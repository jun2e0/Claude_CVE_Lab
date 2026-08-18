# Vulnerability Scan Report — `dynamic-front-end-heartbeat-control` v1.2.998.1

- Generated: 2026-08-18 07:43:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `227db17360a11d3e6fc2e2b42cc52af5ddc4eecaa6a27863873fd85d4fe24d73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 5 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `heartbeat-controller.php:576` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:dfehc_update_heartbeat_interval`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler dfehc_get_recommended_intervals() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `engine/server-load.php:268` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `visitor/cookie-helper.php:454` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `visitor/manager.php:424` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `widget.php:70` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=dfehc_heartbeat_health_status, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `widget.php:130` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=logs, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dynamic-front-end-heartbeat-control
Version:         1.2.998.1
Finding:         broken_access_control via unauth-ajax:dfehc_update_heartbeat_interval
Status:          authz_review
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      dfehc_update_heartbeat_interval -> dfehc_get_recommended_intervals()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
