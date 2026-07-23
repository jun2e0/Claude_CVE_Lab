# Vulnerability Scan Report — `event-organiser` v3.12.10

- Generated: 2026-07-23 07:41:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a5e197fb39e3b7eb6e971db1ce0cc7b73232f2a9ad62c1f58da9cdde5f45fd5b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `event-organiser-calendar.php:259` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/event-organiser-calendar.php
+++ b/event-organiser-calendar.php
@@ -259 +259 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<li role="tab"><a href="#" role="tab" class="nav-tab view-button %s" id="%s">%s</a></li>', ( $id == $current ? 'nav-tab-active' : '' ), $id, $label );
```

### 🟢 LFI — `includes/event.php:1170` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $end/$start)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/event.php
+++ b/includes/event.php
@@ -1170 +1170 @@
+// FIX: use an allowlist; validate_file($schedule['include']) and restrict to a known base dir
 $schedule['include'][] = $start;
```

### ⚪ XSS — `event-organiser-venues.php:288` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/event-organiser-venues.php
+++ b/event-organiser-venues.php
@@ -288 +288 @@
+		// FIX: esc_html( $venue )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="venuedetails" id="eo_venue_form" method="post" action="<?php echo admin_url( 'edit.php?post_type=event&page=venues' ); ?>" <?php do_action( 'eventorganiser_venue_edit_form_tag', $venue ); ?> >
```

### ⚪ XSS — `event-organiser-venues.php:291` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/event-organiser-venues.php
+++ b/event-organiser-venues.php
@@ -291 +291 @@
+			// FIX: esc_html( $venue )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="event-venue" value="<?php echo ( isset( $venue->slug ) ? $venue->slug : '' ) ;?>">
```

### ⚪ XSS — `event-organiser-venues.php:444` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/event-organiser-venues.php
+++ b/event-organiser-venues.php
@@ -444 +444 @@
+			// FIX: esc_html( $venue )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" value="<?php echo get_term_link( $venue, 'event-venue' ); ?>" id="shortlink">
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/event-organiser-ajax.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eofc-format-time`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax eventorganiser_admin_cal_time_format() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `event-organiser-edit.php:276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/event-organiser-edit.php
+++ b/event-organiser-edit.php
@@ -276 +276 @@
+						// FIX: esc_html( $venue )   /* or esc_attr / wp_kses_post depending on context */
 						<option <?php  selected( $venue->term_id, $venue_id );?> value="<?php echo intval( $venue->term_id );?>"><?php echo esc_html( $venue->name ); ?></option>
```

### ⚫ XSS — `event-organiser-settings.php:626` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/event-organiser-settings.php
+++ b/event-organiser-settings.php
@@ -626 +626 @@
+				// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<input type="hidden" name="eventorganiser_options[tab]" value="%s" />', esc_attr( $active_tab ) );
```

### ⚫ XSS — `event-organiser-venues.php:441` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/event-organiser-venues.php
+++ b/event-organiser-venues.php
@@ -441 +441 @@
+				// FIX: esc_html( $venue )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="eo_venue[slug]"value="<?php echo ( isset( $venue->slug ) ? esc_attr( $venue->slug ) : '' ) ;?>" id="<?php echo $term_id; ?>-slug">
```

### ⚫ XSS — `event-organiser-venues.php:446` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/event-organiser-venues.php
+++ b/event-organiser-venues.php
@@ -446 +446 @@
+			// FIX: esc_html( $venue )   /* or esc_attr / wp_kses_post depending on context */
 			<span id='view-post-btn'><a href="<?php echo get_term_link( $venue, 'event-venue' ); ?>" class='button' target='_blank'><?php echo esc_html( $tax->labels->view_item );?></a></span>
```

---

```
======================================
Round Summary

Target:          event-organiser
Version:         3.12.10
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 4
Root Cause:      printf( '<li role="tab"><a href="#" role="tab" class="nav-tab view-button %s" id
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
