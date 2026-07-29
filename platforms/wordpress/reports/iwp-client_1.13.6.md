# Vulnerability Scan Report — `iwp-client` v1.13.6

- Generated: 2026-07-29 07:01:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `768ec5119d9bb2b929c2e7166da5365b407f436b5985165e8e71aef99e053215`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 4 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 RCE — `backup/backup.core.class.php:431` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/backup/backup.core.class.php
+++ b/backup/backup.core.class.php
@@ -431 +431 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $logging_function ) + allowlist
 		call_user_func($logging_function, $logline);
```

### 🟠 PATH_TRAVERSAL — `init.php:2231` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -2231 +2231 @@
+			// FIX: sanitize_file_name( basename( $filename ) ) + base-dir containment check
 			@unlink($filename);
```

### 🟢 XSS — `init.php:446` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $response)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -446 +446 @@
+// FIX: esc_html( $txt )   /* or esc_attr / wp_kses_post depending on context */
 echo ($txt);
```

### 🟢 XSS — `init.php:456` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $response)]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -456 +456 @@
+// FIX: esc_html( $txt )   /* or esc_attr / wp_kses_post depending on context */
 exit($txt);
```

### 🟢 RCE — `init.php:2880` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $data)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -2880 +2880 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $json ) + allowlist
 $json = @call_user_func_array( 'json_encode', $args );
```

### 🟢 RCE — `init.php:2887` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $data)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -2887 +2887 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 return @call_user_func_array( 'json_encode', $args );
```

### ⚪ RCE — `core.class.php:344` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core.class.php
+++ b/core.class.php
@@ -344 +344 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 			call_user_func($this->iwp_mmb_pre_init_actions[$action], $params);
```

### ⚪ LFI — `lib/amazon_s3_bwd_comp/sdk.class.php:1554` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/amazon_s3_bwd_comp/sdk.class.php
+++ b/lib/amazon_s3_bwd_comp/sdk.class.php
@@ -1554 +1554 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		include_once getenv('HOME') . DIRECTORY_SEPARATOR . '.aws' . DIRECTORY_SEPARATOR . 'sdk' . DIRECTORY_SEPARATOR . 'config.inc.php';
```

## Cross-verified false positives

### ⚫ LFI — `init.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -131 +131 @@
+		// FIX: use an allowlist; validate_file($post_data_local) and restrict to a known base dir
 		$post_data_local = file_get_contents('php://input');
```

### ⚫ SQLI — `addons/comments/comments.class.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/comments/comments.class.php
+++ b/addons/comments/comments.class.php
@@ -209 +209 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $insert_reply_res )   /* never interpolate raw */
 			$insert_reply_res = $wpdb->query($wpdb->prepare($insert_reply, $reply_text));
```

### ⚫ SQLI — `init.php:2321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -2321 +2321 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $success )   /* never interpolate raw */
 			$success = $wpdb -> get_col($wpdb->prepare("SELECT redirectLink FROM ".$wpdb->base_prefix."iwp_redirects WHERE oldLink = %s LIMIT 1",$current_url));
```

---

```
======================================
Round Summary

Target:          iwp-client
Version:         1.13.6
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 3
Root Cause:      call_user_func($logging_function, $logline);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
