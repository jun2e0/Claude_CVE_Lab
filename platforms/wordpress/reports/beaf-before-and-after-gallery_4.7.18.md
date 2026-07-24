# Vulnerability Scan Report — `beaf-before-and-after-gallery` v4.7.18

- Generated: 2026-07-24 05:36:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8ad3edd6dd0009a80926303c78d2b6c7a0d1543a6d894d9b42985eb1810f743b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-sidebar-banner.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bafg_black_friday_notice_dismiss_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax bafg_black_friday_notice_dismiss_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-sidebar-banner.php:92` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bafg_black_friday_notice_bafg_dismiss_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax bafg_black_friday_notice_bafg_dismiss_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-sidebar-banner.php:107` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bafg_dashboard_widget_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax bafg_dashboard_widget_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions.php:432` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bafg_review_notice_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bafg_review_notice_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `admin/tf-options/classes/BEAF_Settings.php:592` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/tf-options/classes/BEAF_Settings.php
+++ b/admin/tf-options/classes/BEAF_Settings.php
@@ -592 +592 @@
+												// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 												move_uploaded_file( $tmp_name, $tf_itinerary_fonts . '/' . $sanitized_name );
```

### ⚫ XSS — `inc/Hook/PostType.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Hook/PostType.php
+++ b/inc/Hook/PostType.php
@@ -93 +93 @@
+		// FIX: esc_html( $bafg_scode )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" name="bafg_display_shortcode" class="bafg_display_shortcode" value="<?php echo esc_attr($bafg_scode); ?>" readonly >
```

---

```
======================================
Round Summary

Target:          beaf-before-and-after-gallery
Version:         4.7.18
Finding:         broken_access_control via authed-ajax:bafg_black_friday_notice_dismiss_callback
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_bafg_black_friday_notice_dismiss_callback -> bafg_black_friday_notice_di
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
