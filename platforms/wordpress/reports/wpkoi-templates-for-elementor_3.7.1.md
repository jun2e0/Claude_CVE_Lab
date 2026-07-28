# Vulnerability Scan Report — `wpkoi-templates-for-elementor` v3.7.1

- Generated: 2026-07-28 04:47:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e9d636d8e6f428113dd410f611cf50bd6c6e6caf75532f5e6a6b54965b325fbb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `wpkoi-templates-for-elementor.php:286` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpkoi_handle_notice_response`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpkoi_handle_notice_response() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpkoi-templates-for-elementor
Version:         3.7.1
Finding:         broken_access_control via authed-ajax:wpkoi_handle_notice_response
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpkoi_handle_notice_response -> wpkoi_handle_notice_response()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
