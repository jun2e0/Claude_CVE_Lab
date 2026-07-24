# Vulnerability Scan Report — `feeds-for-youtube` v2.7.0

- Generated: 2026-07-24 13:28:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `078b6a8240e251fd13ee666407dcb1b7d798eb0ddaf90c13a415b99a6de71de5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 8 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 LFI — `inc/Services/Admin/ImporterService.php:33` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/Services/Admin/ImporterService.php
+++ b/inc/Services/Admin/ImporterService.php
@@ -33 +33 @@
+		// FIX: use an allowlist; validate_file($imported_settings) and restrict to a known base dir
 		$imported_settings = file_get_contents( $_FILES['feedFile']['tmp_name'] );
```

### 🔵 LFI — `inc/Builder/SBY_Feed_Saver_Manager.php:72` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/SBY_Feed_Saver_Manager.php
+++ b/inc/Builder/SBY_Feed_Saver_Manager.php
@@ -72 +72 @@
+		// FIX: use an allowlist; validate_file($settings_data['settings']) and restrict to a known base dir
 		if (empty($settings_data['settings']['include'])) {
```

### 🔵 LFI — `inc/Builder/SBY_Feed_Saver_Manager.php:73` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Builder/SBY_Feed_Saver_Manager.php
+++ b/inc/Builder/SBY_Feed_Saver_Manager.php
@@ -73 +73 @@
+			// FIX: use an allowlist; validate_file($settings_data['settings']) and restrict to a known base dir
 			$settings_data['settings']['include'] = array();
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Services/Admin/GUIService.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sby_dismiss_api_key_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sby_dismiss_api_key_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Services/Admin/GUIService.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sby_dismiss_at_warning_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sby_dismiss_at_warning_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Services/Admin/GUIService.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sby_dismiss_connect_warning_button`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sby_dismiss_connect_warning_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Services/Admin/LicenseService.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sby_check_license`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax check_license() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Services/Admin/LicenseService.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sby_dismiss_license_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_license_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Services/Admin/MiscService.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sby_ca_after_remove_clicked`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sby_delete_connected_account() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Services/Admin/Settings/SetupPage.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sby_dismiss_wizard`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_wizard() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Services/Admin/Settings/SingleVideoPage.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sby_all_videos_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_all_video_action() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `inc/Builder/SBY_Source.php:362` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/Builder/SBY_Source.php
+++ b/inc/Builder/SBY_Source.php
@@ -362 +362 @@
+		// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 		$result     = wp_remote_get( $url, $args );
```

### ⚫ SSRF — `inc/Builder/SBY_Source.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/Builder/SBY_Source.php
+++ b/inc/Builder/SBY_Source.php
@@ -399 +399 @@
+		// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 		$result   = wp_remote_get( $user_url, $args );
```

### ⚫ SSRF — `inc/Builder/SBY_Source.php:417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/Builder/SBY_Source.php
+++ b/inc/Builder/SBY_Source.php
@@ -417 +417 @@
+				// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 				$result = wp_remote_get( $instagram_account_url, $args );
```

### ⚫ SSRF — `inc/Helpers/Util.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/Helpers/Util.php
+++ b/inc/Helpers/Util.php
@@ -245 +245 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post( $api_register_url );
```

### ⚫ SSRF — `inc/Helpers/Util.php:261` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/Helpers/Util.php
+++ b/inc/Helpers/Util.php
@@ -261 +261 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get( $api_url, array(
```

---

```
======================================
Round Summary

Target:          feeds-for-youtube
Version:         2.7.0
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 5
Root Cause:      $imported_settings = file_get_contents( $_FILES['feedFile']['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
