# Vulnerability Scan Report — `coupon-creator` v3.5.0

- Generated: 2026-07-27 04:36:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4775c91d500f6fe04ea0cac132ee544a3b0c949fe3af9da2b48df55f47645cf1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `plugin-engine/src/Pngx/Ajax/Dropdown.php:279` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/plugin-engine/src/Pngx/Ajax/Dropdown.php
+++ b/plugin-engine/src/Pngx/Ajax/Dropdown.php
@@ -279 +279 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 			$data = call_user_func_array( [ $this, $args->source ], array_values( (array) $args ) );
```

### 🟡 SSRF — `plugin-engine/src/Pngx/Admin/EDD_Plugin_Updater.php:429` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-engine/src/Pngx/Admin/EDD_Plugin_Updater.php
+++ b/plugin-engine/src/Pngx/Admin/EDD_Plugin_Updater.php
@@ -429 +429 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `plugin-engine/src/Pngx/Admin/EDD_Plugin_Updater.php:437` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-engine/src/Pngx/Admin/EDD_Plugin_Updater.php
+++ b/plugin-engine/src/Pngx/Admin/EDD_Plugin_Updater.php
@@ -437 +437 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 XSS — `plugin-engine/src/Pngx/Admin/EDD_Plugin_Updater.php:453` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-engine/src/Pngx/Admin/EDD_Plugin_Updater.php
+++ b/plugin-engine/src/Pngx/Admin/EDD_Plugin_Updater.php
@@ -453 +453 @@
+// FIX: esc_html( $version_info )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="background:#fff;padding:10px;">' . $version_info->sections['changelog'] . '</div>';
```

### 🟣 BROKEN_ACCESS_CONTROL — `plugin-engine/src/Pngx/Admin/Ajax.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pngx_repeatable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_repeating_items() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/tracking/class-plugin-usage-tracker.php:118` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:goodbye_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax goodbye_form_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `plugin-engine/src/Pngx/Admin/EDD_License.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/plugin-engine/src/Pngx/Admin/EDD_License.php
+++ b/plugin-engine/src/Pngx/Admin/EDD_License.php
@@ -306 +306 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( esc_url_raw( add_query_arg( $api_params, $license_fields['pngx_shop_url'] ) ), array(
```

---

```
======================================
Round Summary

Target:          coupon-creator
Version:         3.5.0
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      $data = call_user_func_array( [ $this, $args->source ], array_values( (array) $a
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
