# Vulnerability Scan Report — `tako-movable-comments` v1.0.7

- Generated: 2026-08-18 07:44:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc49eb250e85ef6ba3a62f6b08b01a58010d54f686eae2bffdccb3d6f44ab6cb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `tako.php:338` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler tako_move_bulk_callback is [ANY-LOGGED-IN? | HIGH] with guard=tako-ajax-nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          tako-movable-comments
Version:         1.0.7
Finding:         broken_access_control via direct SQL write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $results = $wpdb->query( "UPDATE $wpdb->comments SET comment_post_ID = $post_id 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
