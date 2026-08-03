# Vulnerability Scan Report — `grand-media` v1.25.0

- Generated: 2026-08-03 10:20:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2ef22b95766707181dd1e57001a4e793aeeed80c557965c5131de983b82d44f7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/admin.php:67` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -67 +67 @@
+                    // FIX: esc_html( $_GET['gmediablank'] )   /* or esc_attr / wp_kses_post depending on context */
                     background: <?php echo isset( $_GET['gmediablank'] ) ? 'transparent' : '#708090'; ?>;
```

### 🟡 DESERIALIZE — `admin/logs.php:250` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/logs.php
+++ b/admin/logs.php
@@ -250 +250 @@
+// FIX: json_decode($ratings) OR unserialize($ratings, ['allowed_classes' => false])
 $ratings = maybe_unserialize( $item->meta['_rating'][0] );
```

### 🟡 SQLI — `inc/db.connect.php:165` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/db.connect.php
+++ b/inc/db.connect.php
@@ -165 +165 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->query       = $wpdb->get_results( $this->sql_query );
```

### 🟡 SQLI — `inc/db.connect.php:182` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/db.connect.php
+++ b/inc/db.connect.php
@@ -182 +182 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->query = $wpdb->get_results( $this->sql_query );
```

### 🟡 SQLI — `inc/db.connect.php:259` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/db.connect.php
+++ b/inc/db.connect.php
@@ -259 +259 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 $count = $wpdb->get_results(
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/ajax.php:2401` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gmedia_save_waveform`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. unauth-ajax handler gmedia_save_waveform() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['GmediaGallery'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/ajax.php:2425` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gmedia_module_interaction`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler gmedia_module_interaction() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/ajax.php:2542` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gmedia_get_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler gmedia_get_data() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/ajax.php:2291` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gmedia_hash_files`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gmedia_hash_files() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/ajax.php:2338` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gmedia_recreate_images`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gmedia_recreate_images() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `admin/processor/class.processor.modules.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/processor/class.processor.modules.php
+++ b/admin/processor/class.processor.modules.php
@@ -169 +169 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( false === @move_uploaded_file( $modulezip_tmp_name, $to_folder . $filename ) ) {
```

### ⚫ LFI — `app/access.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/access.php
+++ b/app/access.php
@@ -32 +32 @@
+	// FIX: use an allowlist; validate_file($globaldata) and restrict to a known base dir
 	$globaldata = file_get_contents( 'php://input' );
```

### ⚫ LFI — `assets/image-editor/camanjs/proxies/caman_proxy.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/assets/image-editor/camanjs/proxies/caman_proxy.php
+++ b/assets/image-editor/camanjs/proxies/caman_proxy.php
@@ -37 +37 @@
+// FIX: use an allowlist; validate_file($url) and restrict to a known base dir
 readfile($url);
```

### ⚫ XSS — `admin/app.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/app.php
+++ b/admin/app.php
@@ -93 +93 @@
+								// FIX: esc_html( $_SERVER['HTTP_X_REAL_IP'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<br>HTTP X Real IP: ' . ( isset( $_SERVER['HTTP_X_REAL_IP'] ) ? esc_html( $_SERVER['HTTP_X_REAL_IP'] ) : '' );
```

### ⚫ XSS — `admin/pages/addmedia/tpl/upload.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/addmedia/tpl/upload.php
+++ b/admin/pages/addmedia/tpl/upload.php
@@ -35 +35 @@
+				// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 				<span class="badge label-default"><?php echo esc_html( __( 'Maximum $_POST size', 'grand-media' ) . ": {$maxupsize_mb}Mb" ); ?></span>
```

### ⚫ XSS — `inc/media-upload.php:1108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/media-upload.php
+++ b/inc/media-upload.php
@@ -1108 +1108 @@
+							// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 							<span class="badge badge-info label-default"><?php echo esc_html( __( 'Maximum $_POST size', 'grand-media' ) . ": {$maxupsize_mb}Mb" ); ?></span>
```

---

```
======================================
Round Summary

Target:          grand-media
Version:         1.25.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 6
Root Cause:      background: <?php echo isset( $_GET['gmediablank'] ) ? 'transparent' : '#708090'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
