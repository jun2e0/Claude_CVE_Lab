# Vulnerability Scan Report — `better-chat-support` v2.3.1

- Generated: 2026-07-25 02:39:20Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `9333162b29a1c438a166dff4f81e0501386d4e9900d01abd51615b5a919229f5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Helpers/ReviewNotice.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:better-chat-support-review-notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Helpers/ThemeAtelier_Offer_Banner.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:themeatelier_dismiss_offer_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_offer_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          better-chat-support
Version:         2.3.1
Finding:         broken_access_control via authed-ajax:better-chat-support-review-notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_better-chat-support-review-notice -> dismiss_review_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
