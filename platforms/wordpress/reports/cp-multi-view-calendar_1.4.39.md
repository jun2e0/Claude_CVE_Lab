# Vulnerability Scan Report — `cp-multi-view-calendar` v1.4.39

- Generated: 2026-08-23 22:34:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e5da918dec323f500350a36b133a89493712e7f0934efe8a8cd5e65f7310a4f2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `cp-feedback.php:60` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-feedback.php
+++ b/cp-feedback.php
@@ -60 +60 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:24` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -24 +24 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'CP_MVC_LOAD_SCRIPTS', ($_GET["scr"]=="1"?"1":"2") );
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:25` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -25 +25 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'CP_MVC_DATEFORMAT', ($_GET["df"]==""?"": ($_GET["df"]=="1"?"1":"2")) );
```

### 🔵 CONTENT_DELETE — `cp-main-class.inc.php:619` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb_delete, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -619 +619 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         $wpdb->delete($wpdb->prefix."dc_mv_views", array( 'id' => intval($_POST["id"]) ));
```

### 🔶 SQL_INJECTION — `php/datafeed.php:262` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $rows2 reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `banner.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/banner.php
+++ b/banner.php
@@ -33 +33 @@
+					// FIX: esc_html( $codepeople_promote_banner_plugins[sanitize_key($_POST['codepeople_promote_banner_plugin'] )   /* or esc_attr / wp_kses_post depending on context */
 					print '<script>document.location.href="'.esc_js($codepeople_promote_banner_plugins[sanitize_key($_POST['codepeople_promote_banner_plugin'])]['plugin_url']).'";</script>';
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -19 +19 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query( $wpdb->prepare( 'UPDATE `'.$wpdb->prefix.'dc_mv_calendars` SET title=%s,published=%d,owner=%s WHERE id=%d',sanitize_text_field($_GET["name"]), intval($_GET["public"]), sanitize_text_field($_GET["owner"]), intval($_GET['u']) ) );
```

### ⚫ XSS — `cp-main-class.inc.php:549` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -549 +549 @@
+               // FIX: esc_html( $_POST["viewid"] )   /* or esc_attr / wp_kses_post depending on context */
                echo (empty($_POST["viewid"]) || intval($_POST["viewid"]) == 0?'document.getElementById("r'.esc_html($this->prefix).'isediting").value="'.intval($last_id).'";':'').
```

### ⚫ XSS — `cp-publish-wizzard.inc.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-publish-wizzard.inc.php
+++ b/cp-publish-wizzard.inc.php
@@ -172 +172 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <button type="button" id="nextBtn" onclick="window.open('?page=cp_multiview_manage&cpmvc_id=<?php echo intval($this->get_param("cpmvc_id")); ?>');">Edit the Calendar Data</button>
```

---

```
======================================
Round Summary

Target:          cp-multi-view-calendar
Version:         1.4.39
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 4
Root Cause:      wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
