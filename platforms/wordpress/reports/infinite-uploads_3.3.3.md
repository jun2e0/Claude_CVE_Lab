# Vulnerability Scan Report — `infinite-uploads` v3.3.3

- Generated: 2026-09-03 09:56:57Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8a30326549dcbc3259f8920f22cf05bf41de7a8bc92830a9346591aeb2f8fea4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `inc/InfiniteUploadsVideo.php:385` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/InfiniteUploadsVideo.php
+++ b/inc/InfiniteUploadsVideo.php
@@ -385 +385 @@
+            // FIX: use an allowlist; validate_file($result) and restrict to a known base dir
             $result = $this->api_call( "/videos/$video_id/thumbnail", file_get_contents( $_FILES['thumbnailFile']['tmp_name'] ), 'POST_FILE' );
```

### 🟢 OPTIONS_WRITE — `inc/InfiniteUploadsHelper.php:412` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/inc/InfiniteUploadsHelper.php
+++ b/inc/InfiniteUploadsHelper.php
@@ -412 +412 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_site_option( 'iu_file_exclusion_enabled', $value );
```

### 🔵 SQLI — `inc/InfiniteUploadsAdmin.php:546` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/InfiniteUploadsAdmin.php
+++ b/inc/InfiniteUploadsAdmin.php
@@ -546 +546 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
         $result = $wpdb->query( "UPDATE `{$wpdb->base_prefix}infinite_uploads_files` SET errors = 0, transferred = 0 WHERE synced = 0 AND errors >= 3" );
```

### ⚪ SQLI — `inc/InfiniteUploadsAdmin.php:1819` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/InfiniteUploadsAdmin.php
+++ b/inc/InfiniteUploadsAdmin.php
@@ -1819 +1819 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
         $result = $wpdb->query( $query );
```

### 🔶 PHP_OBJECT_INJECTION — `inc/InfiniteUploadsAdmin.php:3393` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=iup_s3_next_token_to_download, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `inc/MediaFolders.php:674` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/MediaFolders.php
+++ b/inc/MediaFolders.php
@@ -674 +674 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $folder )   /* never interpolate raw */
 		$folder = $wpdb->get_row( $wpdb->prepare(
```

### ⚫ SQLI — `inc/MediaFolders.php:768` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/MediaFolders.php
+++ b/inc/MediaFolders.php
@@ -768 +768 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $folder )   /* never interpolate raw */
 			$folder = $wpdb->get_row( $wpdb->prepare(
```

### ⚫ PHP_OBJECT_INJECTION — `libs/action-scheduler/classes/data-stores/ActionScheduler_wpPostStore.php:1065` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('action-scheduler'), not plugin-authored attack surface. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          infinite-uploads
Version:         3.3.3
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 3
Root Cause:      $result = $this->api_call( "/videos/$video_id/thumbnail", file_get_contents( $_F
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
