# Vulnerability Scan Report — `decalog` v4.6.0

- Generated: 2026-08-18 00:30:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7c0a6515f5b86f101322562fba30aa0aacfb189e6ae072124a23d12970ee5adc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 7 |
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/libraries/tracy/Tracy/Session/FileSession.php:51` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/libraries/tracy/Tracy/Session/FileSession.php
+++ b/includes/libraries/tracy/Tracy/Session/FileSession.php
@@ -51 +51 @@
+			// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 			|| !($file = @fopen($path = $this->dir . '/' . self::FilePrefix . $id, 'r+')) // intentionally @
```

### 🟠 HEADER_INJECTION — `includes/libraries/tracy/Tracy/Session/FileSession.php:54` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/libraries/tracy/Tracy/Session/FileSession.php
+++ b/includes/libraries/tracy/Tracy/Session/FileSession.php
@@ -54 +54 @@
+			// FIX: strip CR/LF and sanitize before header( $this )
 			setcookie($this->cookieName, $id, time() + self::CookieLifetime, '/', '', secure: false, httponly: true);
```

### 🟠 LFI — `includes/libraries/tracy/Tracy/Session/FileSession.php:56` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/libraries/tracy/Tracy/Session/FileSession.php
+++ b/includes/libraries/tracy/Tracy/Session/FileSession.php
@@ -56 +56 @@
+			// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 			$file = @fopen($path = $this->dir . '/' . self::FilePrefix . $id, 'c+'); // intentionally @
```

### 🟡 XSS — `includes/libraries/tracy/Tracy/BlueScreen/assets/section-cli.phtml:30` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/tracy/Tracy/BlueScreen/assets/section-cli.phtml
+++ b/includes/libraries/tracy/Tracy/BlueScreen/assets/section-cli.phtml
@@ -30 +30 @@
+// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?= Helpers::escapeHtml($k) ?></th><td><?= $dump($v, $k) ?></td></tr>
```

### 🟡 XSS — `includes/libraries/tracy/Tracy/BlueScreen/assets/section-environment.phtml:46` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/tracy/Tracy/BlueScreen/assets/section-environment.phtml
+++ b/includes/libraries/tracy/Tracy/BlueScreen/assets/section-environment.phtml
@@ -46 +46 @@
+// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?= Helpers::escapeHtml($k) ?></th><td><?= $dump($v, $k) ?></td></tr>
```

### 🟡 XSS — `includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml:34` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml
+++ b/includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml
@@ -34 +34 @@
+// FIX: esc_html( $_SERVER['REQUEST_METHOD'] )   /* or esc_attr / wp_kses_post depending on context */
 <h3><?= Helpers::escapeHtml($_SERVER['REQUEST_METHOD'] ?? 'URL') ?> <a href="<?= Helpers::escapeHtml($source) ?>" target="_blank" rel="noreferrer noopener" style="font-weight: normal"><?= Helpers::escapeHtml($source) ?></a></h3>
```

### 🟡 XSS — `includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml:54` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml
+++ b/includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml
@@ -54 +54 @@
+// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?= Helpers::escapeHtml($k) ?></th><td><?= $dump($v, $k) ?></td></tr>
```

### 🟡 XSS — `includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml:75` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml
+++ b/includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml
@@ -75 +75 @@
+// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?= Helpers::escapeHtml($k) ?></th><td><?= $dump($v, $k) ?></td></tr>
```

### 🟡 XSS — `includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml:89` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml
+++ b/includes/libraries/tracy/Tracy/BlueScreen/assets/section-http.phtml
@@ -89 +89 @@
+// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 <tr><th><?= Helpers::escapeHtml($k) ?></th><td><?= $dump($v, $k) ?></td></tr>
```

### 🟡 DESERIALIZE — `includes/libraries/tracy/Tracy/Session/FileSession.php:67` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/tracy/Tracy/Session/FileSession.php
+++ b/includes/libraries/tracy/Tracy/Session/FileSession.php
@@ -67 +67 @@
+// FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
 $this->data = @unserialize(stream_get_contents($this->file)) ?: []; // @ - file may be empty
```

### 🟢 OPTIONS_WRITE — `includes/system/class-option.php:284` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/includes/system/class-option.php
+++ b/includes/system/class-option.php
@@ -284 +284 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_site_option( DECALOG_PRODUCT_ABBREVIATION . '_' . $option, $value );
```

### ⚪ XSS — `admin/partials/decalog-admin-settings-main.php:88` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/decalog-admin-settings-main.php
+++ b/admin/partials/decalog-admin-settings-main.php
@@ -88 +88 @@
+            // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
             " class="nav-tab <?php echo 'wpcli' === $active_tab ? 'nav-tab-active' : ''; ?>" style="float:right;">WP-CLI</a>
```

### 🔶 FILE_UPLOAD — `includes/api/class-logger.php:194` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in log (reach=FRONTEND) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/libraries/guzzlehttp/Psr7/Utils.php:287` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in streamFor (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/decalog-admin-settings-main.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/decalog-admin-settings-main.php
+++ b/admin/partials/decalog-admin-settings-main.php
@@ -35 +35 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		" class="nav-tab <?php echo 'loggers' === $active_tab ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Loggers', 'decalog' ); ?></a>
```

### ⚫ XSS — `admin/partials/decalog-admin-settings-main.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/decalog-admin-settings-main.php
+++ b/admin/partials/decalog-admin-settings-main.php
@@ -48 +48 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         " class="nav-tab <?php echo 'listeners' === $active_tab ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Listeners', 'decalog' ); ?></a>
```

### ⚫ XSS — `admin/partials/decalog-admin-settings-main.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/decalog-admin-settings-main.php
+++ b/admin/partials/decalog-admin-settings-main.php
@@ -61 +61 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		" class="nav-tab <?php echo 'misc' === $active_tab ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Options', 'decalog' ); ?></a>
```

### ⚫ XSS — `admin/partials/decalog-admin-settings-main.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/decalog-admin-settings-main.php
+++ b/admin/partials/decalog-admin-settings-main.php
@@ -74 +74 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		" class="nav-tab <?php echo 'about' === $active_tab ? 'nav-tab-active' : ''; ?>" style="float:right;"><?php esc_html_e( 'About', 'decalog' ); ?></a>
```

### ⚫ XSS — `admin/partials/decalog-admin-settings-main.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/decalog-admin-settings-main.php
+++ b/admin/partials/decalog-admin-settings-main.php
@@ -102 +102 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		" class="nav-tab <?php echo 'metrics' === $active_tab ? 'nav-tab-active' : ''; ?>" style="float:right;"><?php esc_html_e( 'Metrics', 'decalog' ); ?></a>
```

### ⚫ XSS — `admin/partials/decalog-admin-settings-main.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/decalog-admin-settings-main.php
+++ b/admin/partials/decalog-admin-settings-main.php
@@ -115 +115 @@
+		// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		" class="nav-tab <?php echo 'selfreg' === $active_tab ? 'nav-tab-active' : ''; ?>" style="float:right;"><?php esc_html_e( 'Self-Registration', 'decalog' ); ?></a>
```

---

```
======================================
Round Summary

Target:          decalog
Version:         4.6.0
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 6
Root Cause:      || !($file = @fopen($path = $this->dir . '/' . self::FilePrefix . $id, 'r+')) //
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
