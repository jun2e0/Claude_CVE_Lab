# Vulnerability Scan Report — `wp-google-maps` v10.1.06

- Generated: 2026-07-24 17:21:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `63f2ae5ba2c2c5881f233d1020cf34826e8b55ab1a84f981e64fbeb61ea12f31`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟢 XSS — `legacy-core.php:1593` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/legacy-core.php
+++ b/legacy-core.php
@@ -1593 +1593 @@
+// FIX: esc_html( $fpe_error )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id=\"message\" class=\"error\"><p>".$fpe_error."</p></div>";
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class.admin-notices.php:95` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpgmza_persisten_notice_quick_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax processBackgroundAction() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class.rest-api.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpgmza_report_rest_api_blocked`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler onReportRestAPIBlocked() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class.rest-api.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpgmza_report_rest_api_blocked`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax onReportRestAPIBlocked() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class.rest-api.php:246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class.rest-api.php
+++ b/includes/class.rest-api.php
@@ -246 +246 @@
+				// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 				$body = file_get_contents('php://input');
```

### ⚫ LFI — `includes/class.rest-api.php:1120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class.rest-api.php
+++ b/includes/class.rest-api.php
@@ -1120 +1120 @@
+				// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 				$body = file_get_contents('php://input');
```

### ⚫ XSS — `html/atlas-major/map-edit-page/map-edit-page.html.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/html/atlas-major/map-edit-page/map-edit-page.html.php
+++ b/html/atlas-major/map-edit-page/map-edit-page.html.php
@@ -19 +19 @@
+                    // FIX: esc_html( $_REQUEST['map_id'] )   /* or esc_attr / wp_kses_post depending on context */
                     <code class="am-shortcode-display" id="am_shortcode_display"><?php echo !empty($_REQUEST['map_id']) ? '[wpgmza id="' . intval($_REQUEST['map_id']) . '"]' : ''; ?></code>
```

### ⚫ XSS — `html/atlas-major/map-edit-page/map-edit-page.html.php:310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/html/atlas-major/map-edit-page/map-edit-page.html.php
+++ b/html/atlas-major/map-edit-page/map-edit-page.html.php
@@ -310 +310 @@
+								// FIX: esc_html( $_REQUEST['map_id'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo sprintf(__("<a href='%s' target='BLANK'>Click here to automatically create a Map Page now</a>.", "wp-google-maps"), "admin.php?page=wp-google-maps-menu&amp;action=create-map-page&amp;map_id=". (!empty($_REQUEST['map_id']) ? intval($_REQUEST['map_id']) : ''));
```

### ⚫ XSS — `html/atlas-novus/map-edit-page/map-edit-page.html.php:640` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/html/atlas-novus/map-edit-page/map-edit-page.html.php
+++ b/html/atlas-novus/map-edit-page/map-edit-page.html.php
@@ -640 +640 @@
+								// FIX: esc_html( $_REQUEST['map_id'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo sprintf(__("<a href='%s' target='BLANK'>Click here to automatically create a Map Page now</a>.", "wp-google-maps"), "admin.php?page=wp-google-maps-menu&amp;action=create-map-page&amp;map_id=". (!empty($_REQUEST['map_id']) ? intval($_REQUEST['map_id']) : ''));
```

### ⚫ XSS — `html/map-edit-page/map-edit-page.html.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/html/map-edit-page/map-edit-page.html.php
+++ b/html/map-edit-page/map-edit-page.html.php
@@ -156 +156 @@
+								// FIX: esc_html( $_REQUEST['map_id'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo ". ".sprintf(__("Or <a href='%s' target='BLANK'>click here to automatically create a Map Page now</a>.", "wp-google-maps"), "admin.php?page=wp-google-maps-menu&amp;action=create-map-page&amp;map_id=".(!empty($_REQUEST['map_id']) ? intval($_REQUEST['map_id']) : '' ));
```

### ⚫ SQLI — `includes/class.rest-api.php:954` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.rest-api.php
+++ b/includes/class.rest-api.php
@@ -954 +954 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $active )   /* never interpolate raw */
 						$active = $wpdb->get_var($wpdb->prepare("SELECT active FROM $WPGMZA_TABLE_NAME_MAPS WHERE id = %d", (int)$marker->map_id));
```

### ⚫ OPEN_REDIRECT — `includes/class.settings-page.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.settings-page.php
+++ b/includes/class.settings-page.php
@@ -121 +121 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect(esc_url_raw(wp_unslash($_SERVER['HTTP_REFERER'])));
```

### ⚫ OPEN_REDIRECT — `includes/map-edit-page/class.map-edit-page.php:697` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/map-edit-page/class.map-edit-page.php
+++ b/includes/map-edit-page/class.map-edit-page.php
@@ -697 +697 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_POST['redirect_to'], home_url() ) )
 		wp_redirect(esc_url_raw(wp_unslash($_POST['redirect_to'])));
```

### ⚫ OPEN_REDIRECT — `includes/styling/class.styling-page.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/styling/class.styling-page.php
+++ b/includes/styling/class.styling-page.php
@@ -45 +45 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect(esc_url_raw(wp_unslash($_SERVER['HTTP_REFERER'])));
```

### ⚫ XSS — `legacy-core.php:951` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/legacy-core.php
+++ b/legacy-core.php
@@ -951 +951 @@
+                // FIX: esc_html( $res )   /* or esc_attr / wp_kses_post depending on context */
                 echo "<h2>".__("Delete Marker","wp-google-maps")."</h2><p>".__("Are you sure you want to delete this marker:","wp-google-maps")." <strong>\"".strip_tags($res->address)."?\"</strong> <br /><a href='?page=wp-google-maps-marker-menu&action=trash&marker_id=".(int) intval($_GET['marker_id']) ."&s=1'>".__("Yes","wp-google-maps")."</a> | <a href='?page=wp-google-maps-marker-menu'>".__("No","wp-google-maps")."</a></p>";
```

---

```
======================================
Round Summary

Target:          wp-google-maps
Version:         10.1.06
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 11
Root Cause:      echo "<div id=\"message\" class=\"error\"><p>".$fpe_error."</p></div>";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
