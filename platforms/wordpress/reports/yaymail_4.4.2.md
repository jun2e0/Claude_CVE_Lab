# Vulnerability Scan Report — `yaymail` v4.4.2

- Generated: 2026-07-29 08:18:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e19c5ecd0f3768f4a4c1d254df6461d400bb00153a81d4f7025586164ab9a8cb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 7 |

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

### 🟣 BROKEN_ACCESS_CONTROL — `src/Ajax.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaymail_send_test_mail`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax send_test_mail() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Ajax.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaymail_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax yaymail_review() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Ajax.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaymail_change_ghf_tour`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax change_ghf_tour() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Ajax.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaymail_dismiss_multi_select_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_multi_select_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Ajax.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaymail_dismiss_new_element_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_new_element_notification() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Notices/Ajax.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaymail_dismiss_suggest_addons_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax yaymail_dismiss_suggest_addons_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Notices/Ajax.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaymail_dismiss_upgrade_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax yaymail_dismiss_upgrade_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          yaymail
Version:         4.4.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      $request = wp_remote_post($this->api_url, ['timeout' => 15, 'sslverify' => $veri
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
