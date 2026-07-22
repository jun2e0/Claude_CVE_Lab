# Vulnerability Scan Report — `open-user-map` v1.4.45

- Generated: 2026-07-22 09:39:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1f05ecf1f68f301b7b26249809bd1fca545760eb1eb15713a9001f912ad280a1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `inc/Base/BaseController.php:1333` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/Base/BaseController.php
+++ b/inc/Base/BaseController.php
@@ -1333 +1333 @@
+                                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                                     if ( move_uploaded_file( $tmp, $file_fullpath ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Base/BaseController.php:909` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:oum_toggle_vote`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_toggle_vote() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['oum_vote_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Base/BaseController.php:912` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:oum_get_vote_count`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_get_vote_count() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['oum_vote_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Base/BaseController.php:908` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:oum_toggle_vote`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_toggle_vote() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Pages/Settings.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:oum_dismiss_getting_started_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax getting_started_dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          open-user-map
Version:         1.4.45
Finding:         file_upload via move_uploaded_file
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      if ( move_uploaded_file( $tmp, $file_fullpath ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
