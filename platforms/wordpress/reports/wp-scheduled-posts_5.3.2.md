# Vulnerability Scan Report — `wp-scheduled-posts` v5.3.2

- Generated: 2026-07-23 08:07:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `39806662d7ab303834e4d9edd3493833c944f3d14b2e1694cc0639b4b0a6c48d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsp_el_editor_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsp_el_tab_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/Helper.php:668` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Helper.php
+++ b/includes/Helper.php
@@ -668 +668 @@
+            // FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
             $raw_input = file_get_contents('php://input');
```

### ⚫ SSRF — `includes/Social/SocialProfile.php:662` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/Social/SocialProfile.php
+++ b/includes/Social/SocialProfile.php
@@ -662 +662 @@
+                    // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                     $response = wp_remote_get('https://graph.facebook.com/v6.0/oauth/access_token?grant_type=fb_exchange_token&client_id=' . $app_id . '&client_secret=' . $app_secret . '&fb_exchange_token=' . $tempAccessToken . '');
```

### ⚫ SSRF — `includes/Social/SocialProfile.php:742` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/Social/SocialProfile.php
+++ b/includes/Social/SocialProfile.php
@@ -742 +742 @@
+                    // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                     $response = wp_remote_get('https://graph.instagram.com/access_token?grant_type=ig_exchange_token&client_secret=' . $app_secret . '&access_token=' . $tempAccessToken . '');
```

---

```
======================================
Round Summary

Target:          wp-scheduled-posts
Version:         5.3.2
Finding:         broken_access_control via authed-ajax:wpsp_el_editor_form
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      wp_ajax_wpsp_el_editor_form -> wpsp_el_tab_action()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
