# Vulnerability Scan Report — `instant-emoji-reactions` v1.4.3

- Generated: 2026-09-17 23:12:43Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2054af1126e35b468f45cd3e604dec7d333680a274e14807cc5d1611fd5e1f2c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `instant-emoji-reactions.php:235` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:store_instant_emoji_reaction`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax instant_emoji_reactions_store_reaction() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `instant-emoji-reactions.php:905` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_instant_emoji_reactions_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax instant_emoji_reactions_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `instant-emoji-reactions.php:908` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler instant_emoji_reactions_dismiss_notice is [ANY-LOGGED-IN? | HIGH] with guard=instant_emoji_reactions_admin_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          instant-emoji-reactions
Version:         1.4.3
Finding:         broken_access_control via authed-ajax:store_instant_emoji_reaction
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_store_instant_emoji_reaction -> instant_emoji_reactions_store_reaction()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
