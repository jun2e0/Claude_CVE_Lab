# Vulnerability Scan Report — `ultimate-social-media-icons` v2.9.9

- Generated: 2026-07-24 14:14:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `baf9299b457993beb1d736527effec9535f51ce45455ac5a8d84c3cb8fe1c775`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ LFI — `helpers/sfsi_OAuth.php:304` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/helpers/sfsi_OAuth.php
+++ b/helpers/sfsi_OAuth.php
@@ -304 +304 @@
+          // FIX: use an allowlist; validate_file($POST_INPUT) and restrict to a known base dir
           file_get_contents(self::$POST_INPUT)
```

### 🟣 BROKEN_ACCESS_CONTROL — `libs/controllers/sfsi_forum_notification_popup.php:154` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sfsi_default_hide_admin_notification`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. unauth-ajax handler sfsi_default_hide_admin_notification_callback() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `libs/controllers/sfsi_forum_notification_popup.php:155` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sfsi_default_hide_admin_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax sfsi_default_hide_admin_notification_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ultimate-social-media-icons
Version:         2.9.9
Finding:         lfi via file_get_contents
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      file_get_contents(self::$POST_INPUT)
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
