# Vulnerability Scan Report — `news-ticker-widget-for-elementor` v1.3.7

- Generated: 2026-08-12 08:35:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cd4e05ffdcf090f8775b7c24bbb0aa5962264331e83f991c4578048ffccdd7d2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `elementor-news-ticker.php:135` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:user_dismiss_notice`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler user_dismiss_notice() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `elementor-news-ticker.php:153` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:disable_notice`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler disable_notice() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `elementor-news-ticker.php:134` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:user_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax user_dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `elementor-news-ticker.php:152` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:disable_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax disable_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          news-ticker-widget-for-elementor
Version:         1.3.7
Finding:         broken_access_control via unauth-ajax:user_dismiss_notice
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      user_dismiss_notice -> user_dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
