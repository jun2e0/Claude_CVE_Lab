# Vulnerability Scan Report — `w3-total-cache` v2.10.3

- Generated: 2026-07-30 01:29:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7cb9e635ed02e666abd7879b71eb9f41ea78b4bcd11cb7abd28188a0d864ee93`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 7 |

> Knowledge base has 11 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 LFI — `Util_WpmuBlogmap.php:176` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $w3tc_url)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Util_WpmuBlogmap.php
+++ b/Util_WpmuBlogmap.php
@@ -176 +176 @@
+// FIX: use an allowlist; validate_file($w3tc_data) and restrict to a known base dir
 $w3tc_data = file_get_contents( $filename );
```

### 🟢 RCE — `lib/SNS/lib/requestcore/requestcore.class.php:556` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $this)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/SNS/lib/requestcore/requestcore.class.php
+++ b/lib/SNS/lib/requestcore/requestcore.class.php
@@ -556 +556 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func($this->registered_streaming_read_callback, $curl_handle, $file_handle, $out);
```

### 🟢 RCE — `lib/SNS/lib/requestcore/requestcore.class.php:590` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $this)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/SNS/lib/requestcore/requestcore.class.php
+++ b/lib/SNS/lib/requestcore/requestcore.class.php
@@ -590 +590 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func($this->registered_streaming_write_callback, $curl_handle, $written_total);
```

### ⚪ LFI — `lib/OAuth/W3tcOAuth.php:279` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/OAuth/W3tcOAuth.php
+++ b/lib/OAuth/W3tcOAuth.php
@@ -279 +279 @@
+          // FIX: use an allowlist; validate_file($POST_INPUT) and restrict to a known base dir
           file_get_contents(self::$POST_INPUT)
```

### ⚪ LFI — `lib/SNS/sdk.class.php:29` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/SNS/sdk.class.php
+++ b/lib/SNS/sdk.class.php
@@ -29 +29 @@
+	// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 	include_once getenv('HOME') . DIRECTORY_SEPARATOR . '.aws' . DIRECTORY_SEPARATOR . 'sdk' . DIRECTORY_SEPARATOR . 'config.inc.php';
```

## Cross-verified false positives

### ⚫ LFI — `lib/SNS/services/MessageValidator/Message.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/SNS/services/MessageValidator/Message.php
+++ b/lib/SNS/services/MessageValidator/Message.php
@@ -86 +86 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = json_decode(file_get_contents('php://input'), true);
```

### ⚫ SSRF — `CdnEngine_Azure_MI_Utility.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_setopt_url`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches curl_setopt_url

**Suggested fix (diff):**

```diff
--- a/CdnEngine_Azure_MI_Utility.php
+++ b/CdnEngine_Azure_MI_Utility.php
@@ -87 +87 @@
+// FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 \curl_setopt( $ch, CURLOPT_URL, $w3tc_url );
```

### ⚫ LFI — `pub/sns.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pub/sns.php
+++ b/pub/sns.php
@@ -123 +123 @@
+// FIX: use an allowlist; validate_file($w3tc_sns_input_handle) and restrict to a known base dir
 $w3tc_sns_input_handle = fopen( 'php://input', 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- pre-WP-bootstrap; WP_Filesystem unavailable.
```

### ⚫ XSS — `PageSpeed_Page_View_FromAPI.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/PageSpeed_Page_View_FromAPI.php
+++ b/PageSpeed_Page_View_FromAPI.php
@@ -46 +46 @@
+							// FIX: esc_html( $w3tc_current_tab )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="#" id="w3tcps_control_mobile" class="nav-tab <?php echo ( 'mobile' === $w3tc_current_tab ? 'nav-tab-active' : '' ); ?>"><?php esc_html_e( 'Mobile', 'w3-total-cache' ); ?></a>
```

### ⚫ XSS — `PageSpeed_Page_View_FromAPI.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/PageSpeed_Page_View_FromAPI.php
+++ b/PageSpeed_Page_View_FromAPI.php
@@ -47 +47 @@
+							// FIX: esc_html( $w3tc_current_tab )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="#" id="w3tcps_control_desktop" class="nav-tab <?php echo ( 'desktop' === $w3tc_current_tab ? 'nav-tab-active' : '' ); ?>"><?php esc_html_e( 'Desktop', 'w3-total-cache' ); ?></a>
```

### ⚫ XSS — `UsageStatistics_Page.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/UsageStatistics_Page.php
+++ b/UsageStatistics_Page.php
@@ -216 +216 @@
+		// FIX: esc_html( $new_query_string )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<a href="' . esc_url( 'admin.php?' . http_build_query( $new_query_string ) ) . '">' . esc_html( $w3tc_name ) . '</a>';
```

### ⚫ XSS — `UsageStatistics_Page_PageCacheRequests_View.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/UsageStatistics_Page_PageCacheRequests_View.php
+++ b/UsageStatistics_Page_PageCacheRequests_View.php
@@ -23 +23 @@
+	// FIX: esc_html( $_REQUEST['status_name'] )   /* or esc_attr / wp_kses_post depending on context */
 	<h1><?php esc_html_e( 'Page Cache Reject Requests for ', 'w3-total-cache' ); ?><?php echo esc_html( isset( $_REQUEST['status_name'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['status_name'] ) ) : '' ); ?></h1>
```

---

```
======================================
Round Summary

Target:          w3-total-cache
Version:         2.10.3
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 7
Root Cause:      $w3tc_data = file_get_contents( $filename );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
