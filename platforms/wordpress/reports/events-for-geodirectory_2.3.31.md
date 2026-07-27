# Vulnerability Scan Report — `events-for-geodirectory` v2.3.31

- Generated: 2026-07-27 09:39:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `72743fc2871966da7c001d917e51deb69ca1f69512a944fac591730064391786`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `includes/class-geodir-event-calendar.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-event-calendar.php
+++ b/includes/class-geodir-event-calendar.php
@@ -137 +137 @@
+			// FIX: esc_html( $add_location_filter )   /* or esc_attr / wp_kses_post depending on context */
 			var loc = '&_loc=<?php echo (int)$add_location_filter;?>&_l=<?php echo (int)$location_id;?><?php echo $location_params;?>';
```

### ⚫ XSS — `includes/class-geodir-event-fields.php:2321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-event-fields.php
+++ b/includes/class-geodir-event-fields.php
@@ -2321 +2321 @@
+			// FIX: esc_html( $_REQUEST['event_calendar'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="event_calendar" value="' . esc_attr( $_REQUEST['event_calendar'] ) . '">';
```

---

```
======================================
Round Summary

Target:          events-for-geodirectory
Version:         2.3.31
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
