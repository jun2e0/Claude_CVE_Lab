# Vulnerability Scan Report — `link-library` v7.9.4

- Generated: 2026-08-12 06:16:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `379130efec2227c2dcb52ab3df81b7b1a5e5bf9ab4797019b8c2730f22effedd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🔶 axis_review | 15 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 40 |
| 🔵 inconclusive_authgated | 6 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 27 |
| ⚫ likely_false_positive | 62 |

> Knowledge base has 116 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `link-library-image-generator.php:57` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $cid/$filepath/$filepathtype/$mode/$name/$thumbnailgenerator/$thumbnailsize/$url)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -57 +57 @@
+             // FIX: use an allowlist; validate_file($screenshot) and restrict to a known base dir
              $screenshot = file_get_contents('https://pagespeedonline.googleapis.com/pagespeedonline/v5/runPagespeed?url=' . esc_html( $url ) );
```

### 🟠 LFI — `link-library-link-importer.php:27` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $genoptions)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/link-library-link-importer.php
+++ b/link-library-link-importer.php
@@ -27 +27 @@
+			// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 			$file_contents = file_get_contents( $_FILES['linksfile']['tmp_name'] );
```

### 🟠 LFI — `link-library-link-importer.php:29` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $genoptions)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/link-library-link-importer.php
+++ b/link-library-link-importer.php
@@ -29 +29 @@
+			// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 			$file_contents = file_get_contents( $genoptions['importlinksurl'], false, stream_context_create( $arrContextOptions ) );
```

### 🟠 XSS — `rsspreview.php:31` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/rsspreview.php
+++ b/rsspreview.php
@@ -31 +31 @@
+		// FIX: esc_html( $_GET['feed'] )   /* or esc_attr / wp_kses_post depending on context */
 		<title><?php echo ( empty( $_GET['feed'] ) ) ? 'RSS_PHP' : 'RSS_PHP: ' . $link->post_title; ?></title>
```

### 🟢 XSS — `cssgenerator.php:13` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cssgenerator.php
+++ b/cssgenerator.php
@@ -13 +13 @@
+// FIX: esc_html( $genoptions['fullstylesheet'] )   /* or esc_attr / wp_kses_post depending on context */
 echo stripslashes( $genoptions['fullstylesheet'] );
```

### 🟢 RCE — `link-library-admin.php:556` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -556 +556 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $genoptions ) + allowlist
 extract( $genoptions );
```

### 🟢 RCE — `link-library-admin.php:619` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -619 +619 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $genoptions ) + allowlist
 extract( $genoptions );
```

### 🟢 OPTIONS_WRITE — `link-library-admin.php:659` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -659 +659 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'LinkLibraryGeneral', $genoptions );
```

### 🟢 XSS — `link-library-admin.php:757` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -757 +757 @@
+// FIX: esc_html( $exists )   /* or esc_attr / wp_kses_post depending on context */
 echo '{ "exists": ' . ( $exists ? '1' : '0' ) . ( $hadError ? ', "error" : 1 ' : '' ) . ' }';
```

### 🟢 RCE — `link-library-admin.php:7178` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7178 +7178 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $genoptions ) + allowlist
 extract( $genoptions );
```

### 🟢 XSS — `link-library-admin.php:7277` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7277 +7277 @@
+// FIX: esc_html( $link_image )   /* or esc_attr / wp_kses_post depending on context */
 <img id="actual_link_image" src="<?php echo $link_image ?>" />
```

### 🟢 XSS — `link-library-admin.php:7286` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7286 +7286 @@
+// FIX: esc_html( $link_image )   /* or esc_attr / wp_kses_post depending on context */
 <td><input type="text" style="width:100%" id="link_image" type="link_image" name="link_image" value="<?php echo $link_image; ?>"></td>
```

### 🟢 XSS — `link-library-admin.php:7421` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7421 +7421 @@
+// FIX: esc_html( $genoptions['thumbshotscid'] )   /* or esc_attr / wp_kses_post depending on context */
 cid         : '<?php echo $genoptions['thumbshotscid']; ?>',
```

### 🟢 XSS — `link-library-admin.php:7455` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7455 +7455 @@
+// FIX: esc_html( $genoptions['thumbshotscid'] )   /* or esc_attr / wp_kses_post depending on context */
 cid         : '<?php echo $genoptions['thumbshotscid']; ?>',
```

### 🟢 XSS — `link-library-admin.php:7566` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7566 +7566 @@
+// FIX: esc_html( $link_updated )   /* or esc_attr / wp_kses_post depending on context */
 } ?> id="link_updated" name="link_updated" size="50%" value="<?php echo $link_updated; ?>" />
```

### 🟢 XSS — `link-library-admin.php:7580` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7580 +7580 @@
+// FIX: esc_html( $genoptions['customurl' . $customurlfieldnumber . 'label'] )   /* or esc_attr / wp_kses_post depending on context */
 <td style="width:200px"><?php echo $genoptions['customurl' . $customurlfieldnumber . 'label']; ?></td>
```

### 🟢 XSS — `link-library-admin.php:7588` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7588 +7588 @@
+// FIX: esc_html( $genoptions['customtext' . $customtextfieldnumber . 'label'] )   /* or esc_attr / wp_kses_post depending on context */
 <td style="width:200px"><?php echo $genoptions['customtext' . $customtextfieldnumber . 'label']; ?></td>
```

### 🟢 XSS — `link-library-admin.php:7598` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7598 +7598 @@
+// FIX: esc_html( $genoptions['customlist' . $customlistfieldnumber . 'label'] )   /* or esc_attr / wp_kses_post depending on context */
 <td style="width:200px"><?php echo $genoptions['customlist' . $customlistfieldnumber . 'label']; ?></td>
```

### 🟢 XSS — `link-library-admin.php:7913` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7913 +7913 @@
+// FIX: esc_html( $link_updated )   /* or esc_attr / wp_kses_post depending on context */
 echo date( "Y-m-d H:i", $link_updated );
```

### 🟢 OPTIONS_WRITE — `link-library-admin.php:8052` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -8052 +8052 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option( 'LinkLibraryNetworkOptions', $networkoptions );
```

### 🟢 SQLI — `link-library-admin.php:8207` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -8207 +8207 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $links )   /* never interpolate raw */
 $links  = $wpdb->get_results( $linkquery );
```

### 🟢 FILE_UPLOAD — `link-library-image-generator.php:50` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $cid/$filepath/$filepathtype/$mode/$name/$thumbnailgenerator/$thumbnailsize/$url)]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -50 +50 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $tempfile = download_url( $genthumburl );
```

### 🟢 PATH_TRAVERSAL — `link-library-image-generator.php:52` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $cid/$filepath/$filepathtype/$mode/$name/$thumbnailgenerator/$thumbnailsize/$url)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -52 +52 @@
+// FIX: sanitize_file_name( basename( $tempfile ) ) + base-dir containment check
 copy( $tempfile, $img );
```

### 🟢 FILE_DELETE — `link-library-image-generator.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $cid/$filepath/$filepathtype/$mode/$name/$thumbnailgenerator/$thumbnailsize/$url)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -53 +53 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink( $tempfile );
```

### 🟢 LFI — `link-library-image-generator.php:63` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $cid/$filepath/$filepathtype/$mode/$name/$thumbnailgenerator/$thumbnailsize/$url)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -63 +63 @@
+// FIX: use an allowlist; validate_file($screenshot) and restrict to a known base dir
 $screenshot = file_get_contents('https://pagespeedonline.googleapis.com/pagespeedonline/v5/runPagespeed?url=' . $url2 );
```

### 🟢 LFI — `link-library-image-generator.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $cid/$filepath/$filepathtype/$mode/$name/$thumbnailgenerator/$thumbnailsize/$url)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -70 +70 @@
+// FIX: use an allowlist; validate_file($screenshot) and restrict to a known base dir
 $screenshot = file_get_contents('https://pagespeedonline.googleapis.com/pagespeedonline/v5/runPagespeed?url=' . $url3 );
```

### 🟢 PATH_TRAVERSAL — `link-library-image-generator.php:92` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $cid/$filepath/$filepathtype/$mode/$name/$thumbnailgenerator/$thumbnailsize/$url)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -92 +92 @@
+// FIX: sanitize_file_name( basename( $img ) ) + base-dir containment check
 file_put_contents( $img, $image_data );
```

### 🟢 FILE_UPLOAD — `link-library-image-generator.php:128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $cid/$filepath/$filepathtype/$mode/$name/$thumbnailgenerator/$thumbnailsize/$url)]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -128 +128 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachmentId = wp_insert_attachment( $attachment, $newimagedata, $linkid );
```

### 🟢 RCE — `link-library-image-generator.php:150` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -150 +150 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $generaloptions ) + allowlist
 extract( $generaloptions );
```

### 🟢 OPTIONS_WRITE — `link-library.php:884` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/link-library.php
+++ b/link-library.php
@@ -884 +884 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'LinkLibraryGeneral', $genoptions );
```

### 🟢 OPTIONS_WRITE — `link-library.php:890` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/link-library.php
+++ b/link-library.php
@@ -890 +890 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'LinkLibraryGeneral', $genoptions );
```

### 🟢 OPTIONS_WRITE — `link-library.php:953` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/link-library.php
+++ b/link-library.php
@@ -953 +953 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'LinkLibraryGeneral', $genoptions );
```

### 🟢 LFI — `link-library.php:981` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/link-library.php
+++ b/link-library.php
@@ -981 +981 @@
+// FIX: use an allowlist; validate_file($genoptions['fullstylesheet']) and restrict to a known base dir
 $genoptions['fullstylesheet'] = file_get_contents( $stylesheetlocation );
```

### 🟢 OPTIONS_WRITE — `link-library.php:983` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/link-library.php
+++ b/link-library.php
@@ -983 +983 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'LinkLibraryGeneral', $genoptions );
```

### 🟢 XSS — `link-library.php:1919` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/link-library.php
+++ b/link-library.php
@@ -1919 +1919 @@
+// FIX: esc_html( $linklibraryoutput )   /* or esc_attr / wp_kses_post depending on context */
 $linklibraryoutput .= "\n<!-- Library Settings Info:" . print_r( $options, true ) . "-->\n";
```

### 🟢 XSS — `link-library.php:2094` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/link-library.php
+++ b/link-library.php
@@ -2094 +2094 @@
+// FIX: esc_html( $linklibraryoutput )   /* or esc_attr / wp_kses_post depending on context */
 $linklibraryoutput .= "\n<!-- RSS Library Settings Info:" . print_r( $options, true ) . "-->\n";
```

### 🟢 XSS — `linkpopup.php:268` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/linkpopup.php
+++ b/linkpopup.php
@@ -268 +268 @@
+// FIX: esc_html( $postshortcode_popup_text )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="linkpopup">' . $postshortcode_popup_text . '</div>';
```

### 🟢 PATH_TRAVERSAL — `recaptcha/ReCaptcha/RequestMethod/Socket.php:68` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $length/$string)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/recaptcha/ReCaptcha/RequestMethod/Socket.php
+++ b/recaptcha/ReCaptcha/RequestMethod/Socket.php
@@ -68 +68 @@
+// FIX: sanitize_file_name( basename( $this ) ) + base-dir containment check
 return fwrite($this->handle, $string, (is_null($length) ? strlen($string) : $length));
```

### 🟢 XSS — `render-link-library-addlink-sc.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/render-link-library-addlink-sc.php
+++ b/render-link-library-addlink-sc.php
@@ -120 +120 @@
+// FIX: esc_html( $genoptions['fullstylesheet'] )   /* or esc_attr / wp_kses_post depending on context */
 echo stripslashes( $genoptions['fullstylesheet'] );
```

### 🟢 XSS — `render-link-library-addlink-sc.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/render-link-library-addlink-sc.php
+++ b/render-link-library-addlink-sc.php
@@ -127 +127 @@
+// FIX: esc_html( $LLPluginClass )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo RenderLinkLibraryAddLinkForm( $LLPluginClass, $genoptions, $options, $settings, 'link-library-addlink' ); ?>
```

### 🟢 RCE — `render-link-library-tag-filter-sc.php:9` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $generaloptions)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/render-link-library-tag-filter-sc.php
+++ b/render-link-library-tag-filter-sc.php
@@ -9 +9 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $generaloptions ) + allowlist
 extract( $generaloptions );
```

### 🟢 LFI — `render-link-library-tag-filter-sc.php:40` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $generaloptions)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/render-link-library-tag-filter-sc.php
+++ b/render-link-library-tag-filter-sc.php
@@ -40 +40 @@
+// FIX: use an allowlist; validate_file($link_terms) and restrict to a known base dir
 $link_terms = get_terms( array( 'taxonomy' => $generaloptions['tagtaxonomy'], 'include' => $include_tags, 'exclude' => $exclude_tags ) );
```

### 🟢 RCE — `render-rss-library-sc.php:79` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $generaloptions/$libraryoptions)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/render-rss-library-sc.php
+++ b/render-rss-library-sc.php
@@ -79 +79 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $generaloptions ) + allowlist
 extract( $generaloptions );
```

### 🟢 XSS — `rsspreview.php:39` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/rsspreview.php
+++ b/rsspreview.php
@@ -39 +39 @@
+// FIX: esc_html( $genoptions['fullstylesheet'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo stripslashes( $genoptions['fullstylesheet'] ); ?>
```

### 🔵 XSS — `link-library-image-generator.php:161` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -161 +161 @@
+	    // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 	    echo ll_get_link_image($url, $name, $mode, $linkid, $cid, $filepath, $filepathtype, $generaloptions['thumbnailsize'], $generaloptions['thumbnailgenerator'] );
```

### 🔵 XSS — `link-library-image-generator.php:163` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -163 +163 @@
+	    // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 	    echo ll_get_link_image($url, $name, $mode, $linkid, $generaloptions['pagepeekerid'], $filepath, $filepathtype, $generaloptions['pagepeekersize'], $generaloptions['thumbnailgenerator'] );
```

### 🔵 XSS — `link-library-image-generator.php:165` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-image-generator.php
+++ b/link-library-image-generator.php
@@ -165 +165 @@
+	    // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 	    echo ll_get_link_image($url, $name, $mode, $linkid, $generaloptions['shrinkthewebaccesskey'], $filepath, $filepathtype, $generaloptions['stwthumbnailsize'], $generaloptions['thumbnailgenerator'] );
```

### 🔵 FILE_UPLOAD — `usersubmission.php:471` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/usersubmission.php
+++ b/usersubmission.php
@@ -471 +471 @@
+									// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 									move_uploaded_file( $_FILES['linkfile']['tmp_name'], $target_link_file_name );
```

### 🔵 FILE_UPLOAD — `usersubmission.php:537` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/usersubmission.php
+++ b/usersubmission.php
@@ -537 +537 @@
+									// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 									move_uploaded_file( $_FILES['linkimage']['tmp_name'], $target_file_name );
```

### 🔵 OPEN_REDIRECT — `usersubmission.php:817` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/usersubmission.php
+++ b/usersubmission.php
@@ -817 +817 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $redirectaddress, home_url() ) )
 	wp_redirect( $redirectaddress );
```

### ⚪ XSS — `link-library-admin.php:4041` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4041 +4041 @@
+				// FIX: esc_html( $counter )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo $counter ?>" <?php selected( $settings == $counter ); ?>><?php _e( 'Library', 'link-library' ); ?> <?php echo $counter ?><?php if ( ! empty( $tempoptions ) && isset( $tempoptions['settingssetname'] ) ) {
```

### ⚪ XSS — `link-library-admin.php:4054` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4054 +4054 @@
+						// FIX: esc_html( $counter )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo $counter ?>" <?php selected( $settings == $counter ); ?>><?php _e( 'Library', 'link-library' ); ?> <?php echo $counter ?><?php if ( $tempoptions != "" ) {
```

### ⚪ XSS — `link-library-admin.php:4091` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4091 +4091 @@
+					// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 					<td><?php echo $settings; ?></td>
```

### ⚪ XSS — `link-library-admin.php:4094` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4094 +4094 @@
+					// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 					<td><?php echo "[link-library settings=" . $settings . "]"; ?></td>
```

### ⚪ XSS — `link-library-admin.php:4100` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4100 +4100 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library settings="<?php echo $settings; ?>" categorylistoverride="28"]</td>
```

### ⚪ XSS — `link-library-admin.php:4104` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4104 +4104 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library settings="<?php echo $settings; ?>" excludecategoryoverride="28"]</td>
```

### ⚪ XSS — `link-library-admin.php:4108` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4108 +4108 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library settings="<?php echo $settings; ?>" taglistoverride="28"]</td>
```

### ⚪ XSS — `link-library-admin.php:4112` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4112 +4112 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library settings="<?php echo $settings; ?>" notesoverride=0]</td>
```

### ⚪ XSS — `link-library-admin.php:4116` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4116 +4116 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library settings="<?php echo $settings; ?>" descoverride=0]</td>
```

### ⚪ XSS — `link-library-admin.php:4120` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4120 +4120 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library settings="<?php echo $settings; ?>" rssoverride=0]</td>
```

### ⚪ XSS — `link-library-admin.php:4124` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4124 +4124 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library settings="<?php echo $settings; ?>" tableoverride=0]</td>
```

### ⚪ XSS — `link-library-admin.php:4128` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4128 +4128 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library settings="<?php echo $settings; ?>" maxlinksoverride=5]</td>
```

### ⚪ XSS — `link-library-admin.php:4132` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4132 +4132 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library settings="<?php echo $settings; ?>" linkorderoverride="date"]</td>
```

### ⚪ XSS — `link-library-admin.php:4136` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4136 +4136 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library settings="<?php echo $settings; ?>" linkdirectionoverride="ASC"]</td>
```

### ⚪ XSS — `link-library-admin.php:4145` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4145 +4145 @@
+					// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 					<td><?php echo "[link-library-cats settings=" . $settings . "]"; ?></td>
```

### ⚪ XSS — `link-library-admin.php:4152` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4152 +4152 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library-cats settings="<?php echo $settings; ?>" categorylistoverride="28"]</td>
```

### ⚪ XSS — `link-library-admin.php:4156` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4156 +4156 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library-cats settings="<?php echo $settings; ?>" excludecategoryoverride="28"]</td>
```

### ⚪ XSS — `link-library-admin.php:4160` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4160 +4160 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library-cats settings="<?php echo $settings; ?>" targetlibrary="1"]</td>
```

### ⚪ XSS — `link-library-admin.php:4164` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4164 +4164 @@
+								// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 								<td>[link-library-cats settings="<?php echo $settings; ?>" taglistoverride="42"]</td>
```

### ⚪ XSS — `link-library-admin.php:4174` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4174 +4174 @@
+					// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 					<td><?php echo "[link-library-search settings=" . $settings . "]"; ?></td>
```

### ⚪ XSS — `link-library-admin.php:4181` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4181 +4181 @@
+					// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 					<td><?php echo "[link-library-addlink settings=" . $settings . "]"; ?></td>
```

### ⚪ XSS — `link-library-admin.php:4188` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4188 +4188 @@
+					// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 					<td><?php echo "[link-library-count settings=" . $settings . "]"; ?></td>
```

### ⚪ XSS — `link-library-admin.php:4263` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4263 +4263 @@
+			// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 			<input type='hidden' value='<?php echo $settings; ?>' name='settingsetid' id='settingsetid' />
```

### ⚪ XSS — `link-library-admin.php:6119` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -6119 +6119 @@
+				// FIX: esc_html( $genoptions['thumbnailgenerator'] )   /* or esc_attr / wp_kses_post depending on context */
 				} ?>"><INPUT class="button" type="button" name="genthumbs" <?php disabled( $genoptions['thumbnailgenerator'] == 'thumbshots' && empty( $genoptions['thumbshotscid'] ) ); ?> value="<?php _e( 'Generate Thumbnails and Store locally', 'link-library' ); ?>" onClick="window.location= 'admin.php?page=link-library-settingssets&amp;settings=<?php echo $settings; ?>&amp;_wpnonce=<?php echo wp_create_nonce( 'llgenthumbs' ); ?>&amp;genthumbs=<?php echo $settings; ?>'">
```

### ⚪ XSS — `link-library-admin.php:6122` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -6122 +6122 @@
+					// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 					<INPUT class="button" type="button" name="genfavicons" value="<?php _e( 'Generate Favorite Icons and Store locally', 'link-library' ); ?>" onClick="window.location= 'admin.php?page=link-library-settingssets&amp;settings=<?php echo $settings; ?>&amp;_wpnonce=<?php echo wp_create_nonce( 'llgenfavicons' ); ?>&amp;genfavicons=<?php echo $settings; ?>'">
```

### ⚪ XSS — `link-library-admin.php:7068` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7068 +7068 @@
+		// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 		<input type='hidden' value='<?php echo $settings; ?>' name='settingsetid' id='settingsetid' />
```

### ⚪ FILE_UPLOAD — `link-library-admin.php:7751` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -7751 +7751 @@
+								// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 								$attachmentId = wp_insert_attachment( $attachment, $submitted_url, $link_id );
```

### 🟣 BROKEN_ACCESS_CONTROL — `link-library.php:305` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:link_library_tracker`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler link_library_ajax_tracker() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `link-library.php:307` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:link_library_ajax_update`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler link_library_func() reads/renders post content or meta (via a helper it calls), dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['link_library_ajax_refresh'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `link-library.php:311` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:link_library_popup_content`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler ll_popup_content() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `link-library-admin.php:7738` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $attachmentId reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `link-library-admin.php:8207` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $links reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `cssgenerator.php:13` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=LinkLibraryGeneral)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `cssgenerator.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `render-link-library-addlink-sc.php:120` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=LinkLibraryGeneral)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `render-link-library-addlink-sc.php:127` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=LinkLibraryGeneral)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `rsspreview.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=LinkLibraryGeneral)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `rsspreview.php:59` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=link_rss)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `link-library-image-generator.php:161` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `link-library-image-generator.php:163` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `link-library-image-generator.php:165` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `rsspreview.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `usersubmission.php:4` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler link_library_process_user_submission is [PUBLIC | CRITICAL] with guard=LL_ADDLINK_FORM and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `link-library-admin.php:657` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ll_admin_notices is [ANY-LOGGED-IN? | CRITICAL] with guard=dismissll70update and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `link-library.php:2440` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler link_library_generate_image is [NO-GUARD | HIGH] with guard=wp_ajax_link_library_generate_image,wp_ajax_nopriv_link_library_generate_image and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `link-library-admin.php:1459` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1459 +1459 @@
+			// FIX: esc_html( $array_keys[$currenttab] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="currenttab" class="current-tab" value="<?php echo $array_keys[$currenttab]; ?>">
```

### ⚫ XSS — `link-library-admin.php:1464` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1464 +1464 @@
+					// FIX: esc_html( $tabkey )   /* or esc_attr / wp_kses_post depending on context */
 					<li><a href="#<?php echo $tabkey; ?>" class="ll-tab <?php echo $tabkey; ?> ll-general <?php if ( $currenttab == $index ) echo 'current'; ?>"><?php echo $tabitem; ?></a> | </li>
```

### ⚫ XSS — `link-library-admin.php:1480` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1480 +1480 @@
+				// FIX: esc_html( $currenttab )   /* or esc_attr / wp_kses_post depending on context */
 				jQuery('.content-section:not(:eq(<?php echo $currenttab; ?>))').hide();
```

### ⚫ PATH_TRAVERSAL — `link-library-admin.php:2300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2300 +2300 @@
+// FIX: sanitize_file_name( basename( $fh ) ) + base-dir containment check
 fwrite( $fh, $headerdata );
```

### ⚫ PATH_TRAVERSAL — `link-library-admin.php:2309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2309 +2309 @@
+// FIX: sanitize_file_name( basename( $fh ) ) + base-dir containment check
 fwrite( $fh, $data );
```

### ⚫ OPTIONS_WRITE — `link-library-admin.php:2770` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2770 +2770 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'LinkLibraryGeneral', $genoptions );
```

### ⚫ LFI — `link-library-admin.php:2779` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2779 +2779 @@
+// FIX: use an allowlist; validate_file($genoptions['fullstylesheet']) and restrict to a known base dir
 $genoptions['fullstylesheet'] = $this->validate_css( file_get_contents( $stylesheetlocation ) );
```

### ⚫ OPTIONS_WRITE — `link-library-admin.php:2782` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2782 +2782 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'LinkLibraryGeneral', $genoptions );
```

### ⚫ OPTIONS_WRITE — `link-library-admin.php:2824` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2824 +2824 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'LinkLibraryGeneral', $genoptions );
```

### ⚫ LFI — `link-library-admin.php:991` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -991 +991 @@
+							// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 							$handle = fopen( plugin_dir_path( __FILE__ ) . '/presets/' . $layout->File, "r" );
```

### ⚫ OPTIONS_WRITE — `link-library-admin.php:1013` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1013 +1013 @@
+								// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 								update_option( $settingsname, $options );
```

### ⚫ XSS — `link-library-admin.php:1032` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1032 +1032 @@
+							// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 							echo "<div id='message' class='updated fade'><p><strong>" . __( 'Library #', 'link-library' ) . $settings . " " . __( 'Updated', 'link-library' ) . "!</strong></p></div>";
```

### ⚫ LFI — `link-library-admin.php:1555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1555 +1555 @@
+					// FIX: use an allowlist; validate_file($page_args['include']) and restrict to a known base dir
 					$page_args['include'] = $_POST['page_id'];
```

### ⚫ LFI — `link-library-admin.php:1590` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1590 +1590 @@
+					// FIX: use an allowlist; validate_file($post_args['include']) and restrict to a known base dir
 					$post_args['include'] = $_POST[$post_type . '_id'];
```

### ⚫ XSS — `link-library-admin.php:1673` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1673 +1673 @@
+				// FIX: esc_html( $fh )   /* or esc_attr / wp_kses_post depending on context */
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ LFI — `link-library-admin.php:1673` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1673 +1673 @@
+				// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:1798` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1798 +1798 @@
+					// FIX: strip CR/LF and sanitize before header( $myFile )
 					header( 'Content-Disposition: attachment; filename=' . basename( $myFile ) );
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:1802` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1802 +1802 @@
+					// FIX: strip CR/LF and sanitize before header( $myFile )
 					header( 'Content-Length: ' . filesize( $myFile ) );
```

### ⚫ LFI — `link-library-admin.php:1803` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1803 +1803 @@
+					// FIX: use an allowlist; validate_file($myFile) and restrict to a known base dir
 					readfile( $myFile );
```

### ⚫ XSS — `link-library-admin.php:1814` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1814 +1814 @@
+				// FIX: esc_html( $fh )   /* or esc_attr / wp_kses_post depending on context */
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ LFI — `link-library-admin.php:1814` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1814 +1814 @@
+				// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:1867` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1867 +1867 @@
+					// FIX: strip CR/LF and sanitize before header( $myFile )
 					header( 'Content-Disposition: attachment; filename=' . basename( $myFile ) );
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:1871` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1871 +1871 @@
+					// FIX: strip CR/LF and sanitize before header( $myFile )
 					header( 'Content-Length: ' . filesize( $myFile ) );
```

### ⚫ LFI — `link-library-admin.php:1872` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1872 +1872 @@
+					// FIX: use an allowlist; validate_file($myFile) and restrict to a known base dir
 					readfile( $myFile );
```

### ⚫ XSS — `link-library-admin.php:1881` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1881 +1881 @@
+				// FIX: esc_html( $fh )   /* or esc_attr / wp_kses_post depending on context */
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ LFI — `link-library-admin.php:1881` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1881 +1881 @@
+				// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:1917` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1917 +1917 @@
+					// FIX: strip CR/LF and sanitize before header( $myFile )
 					header( 'Content-Disposition: attachment; filename=' . basename( $myFile ) );
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:1921` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1921 +1921 @@
+					// FIX: strip CR/LF and sanitize before header( $myFile )
 					header( 'Content-Length: ' . filesize( $myFile ) );
```

### ⚫ LFI — `link-library-admin.php:1922` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1922 +1922 @@
+					// FIX: use an allowlist; validate_file($myFile) and restrict to a known base dir
 					readfile( $myFile );
```

### ⚫ LFI — `link-library-admin.php:1940` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1940 +1940 @@
+					// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 					$file_contents = file_get_contents( $_FILES['linkscatfile']['tmp_name'] );
```

### ⚫ XSS — `link-library-admin.php:2003` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2003 +2003 @@
+				// FIX: esc_html( $fh )   /* or esc_attr / wp_kses_post depending on context */
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ LFI — `link-library-admin.php:2003` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2003 +2003 @@
+				// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:2058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2058 +2058 @@
+						// FIX: strip CR/LF and sanitize before header( $myFile )
 						header( 'Content-Disposition: attachment; filename=' . basename( $myFile ) );
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:2062` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2062 +2062 @@
+						// FIX: strip CR/LF and sanitize before header( $myFile )
 						header( 'Content-Length: ' . filesize( $myFile ) );
```

### ⚫ LFI — `link-library-admin.php:2063` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2063 +2063 @@
+						// FIX: use an allowlist; validate_file($myFile) and restrict to a known base dir
 						readfile( $myFile );
```

### ⚫ XSS — `link-library-admin.php:2079` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2079 +2079 @@
+				// FIX: esc_html( $fh )   /* or esc_attr / wp_kses_post depending on context */
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ LFI — `link-library-admin.php:2079` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2079 +2079 @@
+				// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:2111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2111 +2111 @@
+					// FIX: strip CR/LF and sanitize before header( $myFile )
 					header('Content-Disposition: attachment; filename='.basename($myFile));
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:2115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2115 +2115 @@
+					// FIX: strip CR/LF and sanitize before header( $myFile )
 					header('Content-Length: ' . filesize($myFile));
```

### ⚫ LFI — `link-library-admin.php:2116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2116 +2116 @@
+					// FIX: use an allowlist; validate_file($myFile) and restrict to a known base dir
 					readfile($myFile);
```

### ⚫ LFI — `link-library-admin.php:2122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2122 +2122 @@
+				// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 				$handle = fopen( $_FILES['generalsettingsfile']['tmp_name'], "r" );
```

### ⚫ OPTIONS_WRITE — `link-library-admin.php:2143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2143 +2143 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( $settingsname, $options );
```

### ⚫ OPTIONS_WRITE — `link-library-admin.php:2238` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2238 +2238 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'links_updated_date_format', sanitize_text_field( $_POST['links_updated_date_format'] ) );
```

### ⚫ OPEN_REDIRECT — `link-library-admin.php:2267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2267 +2267 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $redirecturl, home_url() ) )
 		wp_redirect( $redirecturl );
```

### ⚫ XSS — `link-library-admin.php:2288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2288 +2288 @@
+				// FIX: esc_html( $fh )   /* or esc_attr / wp_kses_post depending on context */
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ LFI — `link-library-admin.php:2288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2288 +2288 @@
+				// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 				$fh = fopen( $myFile, 'w' ) or die( "can't open file" );
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:2316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches header, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2316 +2316 @@
+					// FIX: strip CR/LF and sanitize before header( $myFile )
 					header('Content-Disposition: attachment; filename='.basename($myFile));
```

### ⚫ HEADER_INJECTION — `link-library-admin.php:2320` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches header, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2320 +2320 @@
+					// FIX: strip CR/LF and sanitize before header( $myFile )
 					header('Content-Length: ' . filesize($myFile));
```

### ⚫ LFI — `link-library-admin.php:2321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 engines agree input reaches readfile, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2321 +2321 @@
+					// FIX: use an allowlist; validate_file($myFile) and restrict to a known base dir
 					readfile($myFile);
```

### ⚫ LFI — `link-library-admin.php:2329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2329 +2329 @@
+				// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 				$handle = fopen( $_FILES['settingsfile']['tmp_name'], "r" );
```

### ⚫ OPTIONS_WRITE — `link-library-admin.php:2350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2350 +2350 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( $settingsname, $options );
```

### ⚫ OPTIONS_WRITE — `link-library-admin.php:2552` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2552 +2552 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $settingsname, $options );
```

### ⚫ OPEN_REDIRECT — `link-library-admin.php:2613` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2613 +2613 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $redirecturl, home_url() ) )
 		wp_redirect( $redirecturl );
```

### ⚫ OPEN_REDIRECT — `link-library-admin.php:2752` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2752 +2752 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $redirecturl, home_url() ) )
 		wp_redirect( $redirecturl );
```

### ⚫ OPEN_REDIRECT — `link-library-admin.php:2790` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2790 +2790 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 		wp_redirect( $redirect_url );
```

### ⚫ OPEN_REDIRECT — `link-library-admin.php:2847` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -2847 +2847 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 		wp_redirect( $redirect_url );
```

### ⚫ XSS — `link-library-admin.php:970` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -970 +970 @@
+				// FIX: esc_html( $_GET['importrowscount'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<div id='message' class='updated fade'><p><strong>" . intval( $_GET['importrowscount'] ) . " " . __( 'row(s) found', 'link-library' ) . ". " . ( isset( $_GET['successimportcount'] ) ? intval( $_GET['successimportcount'] ) : '0' ) . " " . __( 'link(s) imported', 'link-library' ) . ", " . ( isset( $_GET['successupdatecount'] ) ? intval( $_GET['successupdatecount'] ): '0' ) . " " . __( 'link(s) updated', 'link-library' ) . ".</strong></p></div>";
```

### ⚫ XSS — `link-library-admin.php:972` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -972 +972 @@
+				// FIX: esc_html( $_GET['importrowscount'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<div id='message' class='updated fade'><p><strong>" . intval( $_GET['importrowscount'] ) . " " . __( 'row(s) found', 'link-library' ) . ". " . ( isset( $_GET['successimportcount'] ) ? intval( $_GET['successimportcount'] ) : '0' ) . " " . __( 'category(ies) imported', 'link-library' ) . ".</strong></p></div>";
```

### ⚫ XSS — `link-library-admin.php:1060` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -1060 +1060 @@
+							// FIX: esc_html( $_GET['successimportcount'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo "<div id='message' class='updated fade'><p><strong>" . ( isset( $_GET['successimportcount'] ) ? intval( $_GET['successimportcount'] ) : '0' ) . " " . __( 'link(s) imported', 'link-library' ) . ", " . ( isset( $_GET['successupdatecount'] ) ? intval( $_GET['successupdatecount'] ) : '0' ) . " " . __( 'link(s) updated', 'link-library' ) . ".</strong></p></div>";
```

### ⚫ XSS — `link-library-admin.php:4195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4195 +4195 @@
+						// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 						<span><button class="button" type="button" <?php echo "onclick=\"if ( confirm('" . esc_js( sprintf( __( "You are about to Delete Library #'%s'\n  'Cancel' to stop, 'OK' to delete.", "link-library" ), $settings ) ) . "') ) window.location.href='" . wp_nonce_url( 'admin.php?page=link-library-settingssets&amp;deletesettings=' . $settings, 'link-library-delete' ) . "'\""; ?>><?php _e( 'Delete Library', 'link-library' ); ?> <?php echo $settings ?></button></span>
```

### ⚫ XSS — `link-library-admin.php:4196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4196 +4196 @@
+						// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 						<span><button class="button" type="button" <?php echo "onclick=\"if ( confirm('" . esc_js( sprintf( __( "You are about to reset Library '%s'\n  'Cancel' to stop, 'OK' to reset.", "link-library" ), $settings ) ) . "') ) window.location.href='admin.php?page=link-library-settingssets&amp;settings=" . $settings . "&_wpnonce=" . wp_create_nonce( 'llresetsettings' ). "&reset=" . $settings . "'\""; ?>><?php _e( 'Reset current Library', 'link-library' ); ?></button></span>
```

### ⚫ XSS — `link-library-admin.php:4216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/link-library-admin.php
+++ b/link-library-admin.php
@@ -4216 +4216 @@
+				// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 				<button class="button" type="button" <?php echo "onclick=\"if ( confirm('" . esc_js( sprintf( __( "WARNING: You are about to change the layout of Library '%s' and reset all its options to their defaults. You should export your settings if you want to be able to roll back. 'Cancel' to stop, 'OK' to modify.", "link-library" ), $settings ) ) . "') ) window.location.href='admin.php?page=link-library-settingssets&amp;settings=" . $settings . "&_wpnonce=" . wp_create_nonce( 'llnewlayout' ). "&newlayout=" . $layout->ID . "'\""; ?>><?php _e( 'Apply Layout', 'link-library' ); ?> <?php echo $layout->ID; ?></button>
```

---

```
======================================
Round Summary

Target:          link-library
Version:         7.9.4
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      95  FalsePositives(x-verified): 62
Root Cause:      $screenshot = file_get_contents('https://pagespeedonline.googleapis.com/pagespee
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
