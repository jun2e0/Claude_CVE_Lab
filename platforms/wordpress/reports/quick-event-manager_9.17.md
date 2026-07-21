# Vulnerability Scan Report — `quick-event-manager` v9.17

- Generated: 2026-07-17 11:42:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8bd5cbc0b4252c4b702a0bbfd9e4c9df1d3b3ba2433339a7572e02d502e3437e`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `legacy/qem-calendar-functions.php:5` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/legacy/qem-calendar-functions.php
+++ b/legacy/qem-calendar-functions.php
@@ -5 +5 @@
+	// FIX: esc_html( $_POST['atts'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo qem_show_calendar_esc( qem_sanitize_text_or_array_field( $_POST['atts'] ) );
```

### 🟡 XSS — `legacy/quick-event-register.php:486` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/legacy/quick-event-register.php
+++ b/legacy/quick-event-register.php
@@ -486 +486 @@
+// FIX: esc_html( $json )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $json );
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

### 🟡 XSS — `legacy/quick-event-register.php:3262` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/legacy/quick-event-register.php
+++ b/legacy/quick-event-register.php
@@ -3262 +3262 @@
+// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="date_added_asc" ' . selected( 'date_added_asc', $selected, false ) . '>' .
```

### ⚪ LFI — `legacy/qem-paypal-functions.php:37` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/legacy/qem-paypal-functions.php
+++ b/legacy/qem-paypal-functions.php
@@ -37 +37 @@
+        // FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
         $raw_post_data = file_get_contents('php://input');
```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/quick-event-register.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qem_validate_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler qem_ajax_validation() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/quick-event-register.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qem_validate_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax qem_ajax_validation() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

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
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      echo qem_show_calendar_esc( qem_sanitize_text_or_array_field( $_POST['atts'] ) )
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
