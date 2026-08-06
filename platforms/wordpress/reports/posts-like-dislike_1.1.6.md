# Vulnerability Scan Report — `posts-like-dislike` v1.1.6

- Generated: 2026-08-06 00:29:30Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `73c540ed81777639394ae455925599224781cca58fa182ad5fb9b59bc90efbcc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/classes/pld-ajax.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pld_post_ajax_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax like_dislike_action() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/classes/pld-ajax.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pld_post_undo_ajax_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax like_dislike_undo_action() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          posts-like-dislike
Version:         1.1.6
Finding:         broken_access_control via authed-ajax:pld_post_ajax_action
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_pld_post_ajax_action -> like_dislike_action()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
