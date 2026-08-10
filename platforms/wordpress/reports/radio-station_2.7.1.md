# Vulnerability Scan Report — `radio-station` v2.7.1

- Generated: 2026-08-10 01:34:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eeee11bfd8bb4363a6a71c6b81a2ffd02965fc785322d691cbba6a175234f7bc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 14 |
| 🟣 authz_review | 6 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 6 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/post-types-admin.php:4598` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches print_r with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/post-types-admin.php
+++ b/includes/post-types-admin.php
@@ -4598 +4598 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		print_r( $_POST );
```

### 🟡 LFI — `radio-station-admin.php:801` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/radio-station-admin.php
+++ b/radio-station-admin.php
@@ -801 +801 @@
+// FIX: use an allowlist; validate_file($f) and restrict to a known base dir
 $f = fopen( $dir . $file, 'w' );
```

### 🔵 XSS — `includes/post-types-admin.php:4774` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/post-types-admin.php
+++ b/includes/post-types-admin.php
@@ -4774 +4774 @@
+				// FIX: esc_html( $new_shift )   /* or esc_attr / wp_kses_post depending on context */
 				echo "New Override: " . print_r( $new_shift, true );
```

### 🔵 XSS — `includes/post-types-admin.php:4774` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/post-types-admin.php
+++ b/includes/post-types-admin.php
@@ -4774 +4774 @@
+				// FIX: esc_html( $new_shift )   /* or esc_attr / wp_kses_post depending on context */
 				echo "New Override: " . print_r( $new_shift, true );
```

### ⚪ DESERIALIZE — `includes/post-types-admin.php:5268` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/post-types-admin.php
+++ b/includes/post-types-admin.php
@@ -5268 +5268 @@
+				// FIX: json_decode($shifts) OR unserialize($shifts, ['allowed_classes' => false])
 				$shifts = maybe_unserialize( $show_shift['meta_value'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `radio-station-admin.php:1952` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:radio_station_record_subscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax radio_station_record_subscribe() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/master-schedule.php:783` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:radio_station_schedule`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler radio_station_ajax_schedule_loader() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/shortcodes.php:3301` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:radio_station_current_show`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler radio_station_current_show() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/shortcodes.php:4002` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:radio_station_upcoming_shows`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler radio_station_upcoming_shows() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `player/radio-player.php:2485` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:radio_player_state`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler radio_player_state() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `player/radio-player.php:2483` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:radio_player_state`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax radio_player_state() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/schedules.php:268` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=radio_station_current_schedule_)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/schedules.php:340` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=radio_station_current_schedule_)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/shortcodes.php:2150` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=ID)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/support-functions.php:940` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=linked_show_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/support-functions.php:949` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `radio-station-admin.php:714` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in radio_station_playlist_export_page (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/data-feeds.php:188` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=radio_station_schedule_updated, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/post-types-admin.php:7486` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=show_shift_time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/support-functions.php:1380` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=show_avatar, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/times.php:144` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=radio_station_timezone_options, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `radio-station.php:464` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=radio_station_previous_version, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `scheduler/schedule-engine.php:274` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `scheduler/schedule-engine.php:2879` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=schedule_engine_timezone_options, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `player/radio-player.php:2487` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler radio_player_state is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_radio_player_state,wp_ajax_radio_player_state and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1058 +1058 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1101 +1101 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1154 +1154 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1158 +1158 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1208 +1208 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1239 +1239 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1285 +1285 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### ⚫ XSS — `freemius/includes/class-freemius.php:25423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25423 +25423 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `includes/master-schedule.php:803` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/master-schedule.php
+++ b/includes/master-schedule.php
@@ -803 +803 @@
+		// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 		echo "Full Request Inputs: " . esc_html( print_r( array_map( 'sanitize_text_field', $_REQUEST ), true ) );
```

### ⚫ XSS — `includes/master-schedule.php:803` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/master-schedule.php
+++ b/includes/master-schedule.php
@@ -803 +803 @@
+		// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 		echo "Full Request Inputs: " . esc_html( print_r( array_map( 'sanitize_text_field', $_REQUEST ), true ) );
```

### ⚫ XSS — `includes/post-types-admin.php:2550` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/post-types-admin.php
+++ b/includes/post-types-admin.php
@@ -2550 +2550 @@
+		// FIX: esc_html( $shifts )   /* or esc_attr / wp_kses_post depending on context */
 		echo "Posted Shifts: " . esc_html( print_r( $shifts, true ) ) . "\n";
```

### ⚫ XSS — `includes/post-types-admin.php:2550` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/post-types-admin.php
+++ b/includes/post-types-admin.php
@@ -2550 +2550 @@
+		// FIX: esc_html( $shifts )   /* or esc_attr / wp_kses_post depending on context */
 		echo "Posted Shifts: " . esc_html( print_r( $shifts, true ) ) . "\n";
```

---

```
======================================
Round Summary

Target:          radio-station
Version:         2.7.1
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      25  FalsePositives(x-verified): 13
Root Cause:      print_r( $_POST );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
