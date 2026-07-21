# Vulnerability Scan Report — `buddypress-media` v4.7.11

- Generated: 2026-07-21 15:34:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b530d820f6b97c83f548f62e78fab7557886f912c52884bfdf30eab1e0246184`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `app/admin/RTMediaAdmin.php:127` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:install_godam_hide_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax install_godam_hide_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/importers/RTMediaActivityUpgrade.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rtmedia_activity_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rtmedia_activity_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/main/controllers/privacy/RTMediaPrivacy.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rtm_change_activity_privacy`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rtm_change_activity_privacy() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `app/helper/rtUploadAttachment.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/helper/rtUploadAttachment.php
+++ b/app/helper/rtUploadAttachment.php
@@ -117 +117 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $data );
```

### ⚫ SQLI — `app/main/controllers/template/RTMediaTemplate.php:942` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/main/controllers/template/RTMediaTemplate.php
+++ b/app/main/controllers/template/RTMediaTemplate.php
@@ -942 +942 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $comments )   /* never interpolate raw */
 					$comments = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $wpdb->comments WHERE comment_ID = %d limit 100", $id ), ARRAY_A ); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          buddypress-media
Version:         4.7.11
Finding:         broken_access_control via authed-ajax:install_godam_hide_admin_notice
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_install_godam_hide_admin_notice -> install_godam_hide_admin_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
