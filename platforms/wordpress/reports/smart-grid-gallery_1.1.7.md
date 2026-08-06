# Vulnerability Scan Report — `smart-grid-gallery` v1.1.7

- Generated: 2026-08-06 06:09:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c721a9da9f535fe57c29be2f1d00e97f627ead43ec8f0d8a92ca25ebb165efd4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `includes/admin/video-galleries-page.php:140` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/video-galleries-page.php
+++ b/includes/admin/video-galleries-page.php
@@ -140 +140 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results( $query );
```

### 🟡 DESERIALIZE — `includes/view/class-ajax-call.php:193` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/view/class-ajax-call.php
+++ b/includes/view/class-ajax-call.php
@@ -193 +193 @@
+// FIX: json_decode($hash) OR unserialize($hash, ['allowed_classes' => false])
 $hash = unserialize(wp_remote_fopen($protocol . "vimeo.com/api/v2/video/" . $videourl[0] . ".php"));
```

### 🟡 DESERIALIZE — `includes/view/class-ajax-call.php:325` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/view/class-ajax-call.php
+++ b/includes/view/class-ajax-call.php
@@ -325 +325 @@
+// FIX: json_decode($hash) OR unserialize($hash, ['allowed_classes' => false])
 $hash = unserialize(wp_remote_fopen($protocol . "vimeo.com/api/v2/video/" . $videourl[0] . ".php"));
```

### 🟡 DESERIALIZE — `includes/view/class-ajax-call.php:394` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/view/class-ajax-call.php
+++ b/includes/view/class-ajax-call.php
@@ -394 +394 @@
+// FIX: json_decode($hash) OR unserialize($hash, ['allowed_classes' => false])
 $hash = unserialize(wp_remote_fopen($protocol . "vimeo.com/api/v2/video/" . $videourl[0] . ".php"));
```

### 🟡 DESERIALIZE — `includes/view/class-ajax-call.php:445` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/view/class-ajax-call.php
+++ b/includes/view/class-ajax-call.php
@@ -445 +445 @@
+// FIX: json_decode($hash) OR unserialize($hash, ['allowed_classes' => false])
 $hash = unserialize(wp_remote_fopen($protocol . "vimeo.com/api/v2/video/" . $videourl[0] . ".php"));
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/view/class-ajax-call.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:admin_origincode_gallery_video_shortecode`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler origincode_gallery_video_admin_ajax_shortecode_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['origincode_gallery_video_insert_shortecode', 'origincode_gallery_video_shortecode_change_view_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/view/class-ajax-call.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:admin_origincode_gallery_video_shortecode`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax origincode_gallery_video_admin_ajax_shortecode_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/lightbox-settings.php:40` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/view/class-ajax-call.php:605` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler share_count_views_ajax_callback_function is [NO-GUARD | HIGH] with guard=wp_ajax_share_count_ajax_callback and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/admin-functions.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/admin-functions.php
+++ b/includes/admin/admin-functions.php
@@ -180 +180 @@
+        // FIX: esc_html( $_POST['page_number'] )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_attr(absint($_POST['page_number']));
```

### ⚫ XSS — `includes/admin/admin-functions.php:186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/admin-functions.php
+++ b/includes/admin/admin-functions.php
@@ -186 +186 @@
+        // FIX: esc_html( $_POST["serch_or_not"] )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_attr($_POST["serch_or_not"]);
```

### ⚫ XSS — `templates/admin/galleries-list-page.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/galleries-list-page.php
+++ b/templates/admin/galleries-list-page.php
@@ -144 +144 @@
+					       // FIX: esc_html( $_POST['asc_or_desc'] )   /* or esc_attr / wp_kses_post depending on context */
 					       echo esc_attr( stripslashes( $_POST['asc_or_desc'] ) );
```

### ⚫ XSS — `templates/admin/galleries-list-page.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/galleries-list-page.php
+++ b/templates/admin/galleries-list-page.php
@@ -147 +147 @@
+					// FIX: esc_html( $_POST['order_by'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_attr( stripslashes( $_POST['order_by'] ) );
```

---

```
======================================
Round Summary

Target:          smart-grid-gallery
Version:         1.1.7
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 4
Root Cause:      $rows = $wpdb->get_results( $query );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
