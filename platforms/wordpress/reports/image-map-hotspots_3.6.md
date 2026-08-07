# Vulnerability Scan Report — `image-map-hotspots` v3.6

- Generated: 2026-08-07 09:53:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `84574faa79724018d4d1b8a5863ff636a44ea2dc7fc92658bfcd843572695064`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 2 |
| 🔵 inconclusive_authgated | 5 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `index.php:196` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -196 +196 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SQLI — `settings/plugin-settings.php:23` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -23 +23 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE {$wpdb->prefix}options set
```

### 🔵 SQLI — `settings/plugin-settings.php:29` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -29 +29 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('imh_6310_font_awesome_status', '". $_POST['font_awesome'] ."')");
```

### 🔵 SQLI — `settings/plugin-settings.php:36` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -36 +36 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('imh_6310_selected_server', '". $_POST['imh_6310_selected_server'] ."')");
```

### 🔵 XSS — `settings/plugin-settings.php:58` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -58 +58 @@
+             // FIX: esc_html( $font_awesome )   /* or esc_attr / wp_kses_post depending on context */
              <input type="radio" name="font_awesome" value="1" <?php echo ($font_awesome == 1) ? ' checked':'' ?>> Inactive
```

### 🔵 XSS — `settings/plugin-settings.php:67` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -67 +67 @@
+            // FIX: esc_html( $imh_6310_selected_server )   /* or esc_attr / wp_kses_post depending on context */
             <input type="radio" name="imh_6310_selected_server" value="1"  <?php echo ($imh_6310_selected_server != 2) ? ' checked':'' ?>> Server 1 &nbsp;&nbsp;&nbsp;
```

### 🔵 XSS — `settings/plugin-settings.php:68` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -68 +68 @@
+            // FIX: esc_html( $imh_6310_selected_server )   /* or esc_attr / wp_kses_post depending on context */
             <input type="radio" name="imh_6310_selected_server" value="2" <?php echo ($imh_6310_selected_server == 2) ? ' checked':'' ?>> Server 2
```

### ⚪ XSS — `header.php:4` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -4 +4 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=imh-6310-image-map-hotspot"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'imh-6310-image-map-hotspot') echo "imh-6310-menu-active" ?>">All Image Map Hotspot</a>
```

### ⚪ XSS — `header.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -7 +7 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=imh-6310-image-map-hotspot-license"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'imh-6310-image-map-hotspot-license') echo "imh-6310-menu-active" ?>">License</a>
```

### ⚪ XSS — `header.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -10 +10 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=imh-6310-image-map-hotspot-use"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'imh-6310-image-map-hotspot-use') echo "imh-6310-menu-active" ?>">Help</a>
```

### ⚪ XSS — `header.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -13 +13 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=imh-6310-image-map-hotspot-import-export"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'imh-6310-image-map-hotspot-import-export') echo "imh-6310-menu-active" ?>">Export / Import Plugin</a>
```

### ⚪ XSS — `header.php:16` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -16 +16 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=imh-6310-wpmart-plugins"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'imh-6310-wpmart-plugins') echo "imh-6310-menu-active" ?> imh-6310-plugin-menu">WpMart Plugins</a>
```

### 🔶 FILE_UPLOAD — `functions.php:132` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in imh_6310_check_license (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `functions.php:143` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from SLASHED-REQUEST in imh_6310_check_license - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `settings/annotation.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/annotation.php
+++ b/settings/annotation.php
@@ -15 +15 @@
+            // FIX: esc_html( $_GET['styleid'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div class="shortcode">Shortcode <input type="text" class="imh-6310-6330-shortcode" onclick="this.setSelectionRange(0, this.value.length)" value="[imh_6310_image_map id=&quot;'.esc_attr($_GET['styleid']).'&quot;]"></div>';
```

### ⚫ SQLI — `settings/save.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/save.php
+++ b/settings/save.php
@@ -11 +11 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
       $wpdb->query($wpdb->prepare("UPDATE $style_table SET name = %s, css = %s WHERE id = %d", $name, $css, $id));
```

### ⚫ SQLI — `settings/save.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/save.php
+++ b/settings/save.php
@@ -13 +13 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
       $wpdb->query($wpdb->prepare("INSERT into $style_table SET name = %s, css = %s", $name, $css));
```

### ⚫ SSRF — `functions.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in imh_6310_check_license, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### ⚫ SSRF — `functions.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in imh_6310_check_license, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### ⚫ SSRF — `functions.php:225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in imh_6310_check_license, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### ⚫ SSRF — `functions.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in imh_6310_check_license, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          image-map-hotspots
Version:         3.6
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      14  FalsePositives(x-verified): 7
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
