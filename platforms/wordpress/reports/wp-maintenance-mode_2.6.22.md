# Vulnerability Scan Report — `wp-maintenance-mode` v2.6.22

- Generated: 2026-07-23 01:42:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `467d859986d48e26e7508442b34c8f3e0f545cdd4b1bc3815ce6cee631320db3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 8 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/classes/wp-maintenance-mode-admin.php:726` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/wp-maintenance-mode-admin.php
+++ b/includes/classes/wp-maintenance-mode-admin.php
@@ -726 +726 @@
+			// FIX: use an allowlist; validate_file($template) and restrict to a known base dir
 			$template      = json_decode( file_get_contents( WPMM_TEMPLATES_PATH . $category . '/' . $template_slug . '/blocks-export.json' ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/wp-maintenance-mode-admin.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpmm_select_page`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax select_page() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/wp-maintenance-mode-admin.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpmm_insert_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax insert_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/wp-maintenance-mode-admin.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpmm_skip_insert_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax skip_insert_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/wp-maintenance-mode-admin.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpmm_skip_wizard`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax skip_wizard() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/wp-maintenance-mode-admin.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpmm_subscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax subscribe_newsletter() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/wp-maintenance-mode-admin.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpmm_change_template_category`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax change_template_category() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/wp-maintenance-mode-admin.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpmm_toggle_gutenberg`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax toggle_gutenberg() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/wp-maintenance-mode-admin.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpmm_update_sdk_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpmm_update_sdk_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-maintenance-mode
Version:         2.6.22
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      $template      = json_decode( file_get_contents( WPMM_TEMPLATES_PATH . $category
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
