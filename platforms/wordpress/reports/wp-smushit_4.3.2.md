# Vulnerability Scan Report — `wp-smushit` v4.3.2

- Generated: 2026-09-13 07:50:56Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2e2f9465c7b7ee8d541d77a90187c35e218af784600f86d3105e7034d4f96650`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `core/lazy-load/video-embed/class-video-thumbnail-controller.php:50` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/core/lazy-load/video-embed/class-video-thumbnail-controller.php
+++ b/core/lazy-load/video-embed/class-video-thumbnail-controller.php
@@ -50 +50 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $thumbnail_url, home_url() ) )
 		header( "Location: {$thumbnail_url}", true, 301 );
```

### 🟠 HEADER_INJECTION — `core/lazy-load/video-embed/class-video-thumbnail-controller.php:50` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/lazy-load/video-embed/class-video-thumbnail-controller.php
+++ b/core/lazy-load/video-embed/class-video-thumbnail-controller.php
@@ -50 +50 @@
+		// FIX: strip CR/LF and sanitize before header( $thumbnail_url )
 		header( "Location: {$thumbnail_url}", true, 301 );
```

### 🟢 RCE — `core/class-file-system.php:21` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $path)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/class-file-system.php
+++ b/core/class-file-system.php
@@ -21 +21 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 return call_user_func_array( 'file_get_contents', $args );
```

### 🟢 PLUGIN_INSTALL — `core/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/core/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/core/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -106 +106 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activate = $this->activate_plugin( $plugin_path );
```

### ⚪ PLUGIN_INSTALL — `core/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:127` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/core/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -127 +127 @@
+	// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 	public function activate_plugin( $plugin_slug ) {
```

### ⚪ PLUGIN_INSTALL — `core/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:133` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/core/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -133 +133 @@
+		// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 		$activate = activate_plugin( $plugin_slug );
```

### ⚪ RCE — `core/product-analytics/class-product-analytics-controller.php:781` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/product-analytics/class-product-analytics-controller.php
+++ b/core/product-analytics/class-product-analytics-controller.php
@@ -781 +781 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $properties ) + allowlist
 			$properties = call_user_func( array( $this, $filter_callback ), $properties );
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/class-settings.php:255` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:reset_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reset() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/modules/class-dir.php:108` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:get_dir_smush_stats`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax get_dir_smush_stats() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/frontend/class-frontend-controller.php:1046` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/integrations/class-common.php:256` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `core/external/hub-connector/inc/class-remote.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/core/external/hub-connector/inc/class-remote.php
+++ b/core/external/hub-connector/inc/class-remote.php
@@ -86 +86 @@
+		// FIX: use an allowlist; validate_file($raw_json) and restrict to a known base dir
 		$raw_json = file_get_contents( 'php://input' );
```

### ⚫ FILE_UPLOAD — `vendor_prefixed/guzzlehttp/psr7/src/Utils.php:249` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor_prefixed'), not plugin-authored attack surface. axis upload: NO-EXT-CHECK in streamFor (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-smushit
Version:         4.3.2
Finding:         open_redirect via header_location
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 2
Root Cause:      header( "Location: {$thumbnail_url}", true, 301 );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
