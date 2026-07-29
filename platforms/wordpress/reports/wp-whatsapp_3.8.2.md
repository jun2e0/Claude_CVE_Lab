# Vulnerability Scan Report — `wp-whatsapp` v3.8.2

- Generated: 2026-07-29 03:17:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `47622d112282a01c019aba428d79190f662406ce70e64ac1f2524d05c27aa2a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 9 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php:386` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php
+++ b/vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php
@@ -386 +386 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post($this->api_url, ['timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params]);
```

### 🟡 DESERIALIZE — `vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php:391` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php
+++ b/vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php
@@ -391 +391 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize($version_info->sections);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Settings.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_wa_set_account_position`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax set_account_position() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Settings.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_wa_set_account_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax set_account_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Settings.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_wa_save_display_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_display_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Settings.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_wa_save_design_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_design_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Settings.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_wa_save_woocommerce_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_woocommerce_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Settings.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_wa_save_analytics_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_analytics_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Settings.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_wa_save_url_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_url_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Settings.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_wa_save_user_role_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_user_role_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Upgrade.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:njt_wa_restore`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax runRestore() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-whatsapp
Version:         3.8.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      $request = wp_remote_post($this->api_url, ['timeout' => 15, 'sslverify' => $veri
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
