# Vulnerability Scan Report — `fusewp` v1.1.26.0

- Generated: 2026-07-25 02:54:25Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `002f9dafc6ad2d4dee864f2c3e168cdee162a90331887bc55add2a9e0e2d5853`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 RCE — `src/core/src/Functions/functions.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $var)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/core/src/Functions/functions.php
+++ b/src/core/src/Functions/functions.php
@@ -168 +168 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $var ) + allowlist
 return is_scalar($var) ? call_user_func($callback, $var) : $var;
```

### 🔵 RCE — `src/core/src/Functions/CustomSettingsPageApi.php:287` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/core/src/Functions/CustomSettingsPageApi.php
+++ b/src/core/src/Functions/CustomSettingsPageApi.php
@@ -287 +287 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize_callable ) + allowlist
             call_user_func($sanitize_callable, $_POST[$this->option_name]),
```

### ⚪ XSS — `src/core/src/Admin/SettingsPage/views/sync/destination.php:26` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/views/sync/destination.php
+++ b/src/core/src/Admin/SettingsPage/views/sync/destination.php
@@ -26 +26 @@
+        // FIX: esc_html( $is_edit_page )   /* or esc_attr / wp_kses_post depending on context */
         <div class="fusewp-no-actions-message"<?php echo  $is_edit_page && ! empty($db_destinations) ? ' style="display:none"' : ''; ?>>
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/core/src/Admin/SettingsPage/LicenseUpgrader.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fusewp_connect_process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `src/core/third-party-authifly/authifly/src/Thirdparty/OAuth/OAuthRequest.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('thirdparty'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/core/third-party-authifly/authifly/src/Thirdparty/OAuth/OAuthRequest.php
+++ b/src/core/third-party-authifly/authifly/src/Thirdparty/OAuth/OAuthRequest.php
@@ -52 +52 @@
+                // FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
                 $post_data  = OAuthUtil::parse_parameters(file_get_contents(self::$POST_INPUT));
```

### ⚫ XSS — `src/core/src/Admin/SettingsPage/views/sync/sidebar.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/core/src/Admin/SettingsPage/views/sync/sidebar.php
+++ b/src/core/src/Admin/SettingsPage/views/sync/sidebar.php
@@ -24 +24 @@
+                // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="submitdelete deletion fusewp-confirm-delete" href="<?php echo  esc_url(SyncList::delete_url(absint($_GET['id']))); ?>">
```

### ⚫ XSS — `src/core/src/Integrations/AbstractOauthAdminSettingsPage.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/core/src/Integrations/AbstractOauthAdminSettingsPage.php
+++ b/src/core/src/Integrations/AbstractOauthAdminSettingsPage.php
@@ -24 +24 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             echo '<strong>' . sprintf(esc_html__('%s Error:', 'fusewp'), $this->integrationInstance->title) . '</strong> ' . esc_html($_GET['oauth-error']);
```

---

```
======================================
Round Summary

Target:          fusewp
Version:         1.1.26.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 3
Root Cause:      return is_scalar($var) ? call_user_func($callback, $var) : $var;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
