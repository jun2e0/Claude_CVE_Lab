# Vulnerability Scan Report — `wp-dark-mode` v5.3.10

- Generated: 2026-07-26 03:04:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `51bb30cd9cb7f2d69683c185f9a05b525f33f060e66be6ca281d391e705c2aab`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/social-share/class-social-share.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdm_social_share_counter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpdm_social_share_counter() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/social-share/class-social-share.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:no_priv_wpdm_social_share_counter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpdm_social_share_counter() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/modules/social-share/class-social-share.php:629` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/modules/social-share/class-social-share.php
+++ b/includes/modules/social-share/class-social-share.php
@@ -629 +629 @@
+			// FIX: use an allowlist; validate_file($inputs) and restrict to a known base dir
 			$inputs = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/modules/social-share/class-social-share.php:820` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/modules/social-share/class-social-share.php
+++ b/includes/modules/social-share/class-social-share.php
@@ -820 +820 @@
+			// FIX: use an allowlist; validate_file($inputs) and restrict to a known base dir
 			$inputs = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          wp-dark-mode
Version:         5.3.10
Finding:         broken_access_control via authed-ajax:wpdm_social_share_counter
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_wpdm_social_share_counter -> wpdm_social_share_counter()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
