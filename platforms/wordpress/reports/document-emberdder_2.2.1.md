# Vulnerability Scan Report — `document-emberdder` v2.2.1

- Generated: 2026-07-26 06:35:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1cc2d6b0fb5ff66fca39e932d877e7b6872d9d658495648e8044a1daa6cc2617`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/features/class-bplde-ajaxcall.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:de_track_download`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler de_track_download() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['de_track_download_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/features/class-bplde-ajaxcall.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:de_track_download`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax de_track_download() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          document-emberdder
Version:         2.2.1
Finding:         broken_access_control via unauth-ajax:de_track_download
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      de_track_download -> de_track_download()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
