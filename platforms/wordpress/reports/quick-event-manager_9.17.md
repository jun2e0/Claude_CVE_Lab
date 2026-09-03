# Vulnerability Scan Report — `quick-event-manager` v9.17

- Generated: 2026-09-03 09:59:07Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8bd5cbc0b4252c4b702a0bbfd9e4c9df1d3b3ba2433339a7572e02d502e3437e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 3 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 9 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `legacy/qem-calendar-functions.php:5` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/legacy/qem-calendar-functions.php
+++ b/legacy/qem-calendar-functions.php
@@ -5 +5 @@
+	// FIX: esc_html( $_POST['atts'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo qem_show_calendar_esc( qem_sanitize_text_or_array_field( $_POST['atts'] ) );
```

### 🟡 XSS — `legacy/quick-event-register.php:3231` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/legacy/quick-event-register.php
+++ b/legacy/quick-event-register.php
@@ -3231 +3231 @@
+// FIX: esc_html( $content_escaped )   /* or esc_attr / wp_kses_post depending on context */
 echo $content_escaped;
```

### 🟡 XSS — `legacy/quick-event-register.php:3254` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/legacy/quick-event-register.php
+++ b/legacy/quick-event-register.php
@@ -3254 +3254 @@
+// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="surname"  ' . selected( 'surname', $selected, false ) . '>' .
```

### 🟡 XSS — `legacy/quick-event-register.php:3259` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/legacy/quick-event-register.php
+++ b/legacy/quick-event-register.php
@@ -3259 +3259 @@
+// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="email"  ' . selected( 'email', $selected, false ) . '>' .
```

### 🟢 OPTIONS_WRITE — `legacy/quick-event-manager-settings.php:3263` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/quick-event-manager-settings.php
+++ b/legacy/quick-event-manager-settings.php
@@ -3263 +3263 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('qem_addons', $addons);
```

### 🟢 RCE — `legacy/shortcodes/qem-qemcalendar.php:36` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $atts)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/legacy/shortcodes/qem-qemcalendar.php
+++ b/legacy/shortcodes/qem-qemcalendar.php
@@ -36 +36 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $natts ) + allowlist
 extract( shortcode_atts( $natts, $atts ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/quick-event-manager.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qem_ajax_calendar`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler qem_ajax_calendar() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/quick-event-manager.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qem_download_ics`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler qem_download_ics() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/quick-event-register.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qem_validate_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax qem_ajax_validation() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `legacy/qem-calendar-functions.php:5` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `legacy/qem-ics-functions.php:29` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `legacy/quick-event-manager-settings.php:2774` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in qem_template__premium_only (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `legacy/qem-paypal-functions.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/legacy/qem-paypal-functions.php
+++ b/legacy/qem-paypal-functions.php
@@ -37 +37 @@
+        // FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
         $raw_post_data = file_get_contents('php://input');
```

### ⚫ XSS — `legacy/quick-event-register.php:486` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/legacy/quick-event-register.php
+++ b/legacy/quick-event-register.php
@@ -486 +486 @@
+// FIX: esc_html( $json )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $json );
```

### ⚫ BROKEN_ACCESS_CONTROL — `legacy/quick-event-register.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:qem_validate_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler qem_ajax_validation() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          quick-event-manager
Version:         9.17
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 3
Root Cause:      echo qem_show_calendar_esc( qem_sanitize_text_or_array_field( $_POST['atts'] ) )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
