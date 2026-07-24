# Vulnerability Scan Report — `socialsnap` v1.4.2

- Generated: 2026-07-24 04:19:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a41af6b9baaadde4039ce50fa01102e07e251fd68c6b203e3778bbd7c8a5d2a2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 6 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/admin/settings/class-settings.php:338` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-settings.php
+++ b/includes/admin/settings/class-settings.php
@@ -338 +338 @@
+		// FIX: use an allowlist; validate_file($import_data) and restrict to a known base dir
 		$import_data = json_decode( file_get_contents( $_FILES['file']['tmp_name'] ), true );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/follow/class-follow.php:106` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ss_sf_counts`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler get_follow_count_ajax() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['socialsnap_social_follow_count'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/follow/class-follow.php:105` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ss_sf_counts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax get_follow_count_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/share/actions.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ss_social_share_clicks`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler socialsnap_update_share_count_click() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['socialsnap-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/share/actions.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ss_social_share_clicks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax socialsnap_update_share_count_click() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/share/functions.php:417` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ss_social_share_api_counts`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler socialsnap_refresh_share_counts() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['socialsnap-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/share/functions.php:416` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ss_social_share_api_counts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax socialsnap_refresh_share_counts() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          socialsnap
Version:         1.4.2
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      $import_data = json_decode( file_get_contents( $_FILES['file']['tmp_name'] ), tr
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
