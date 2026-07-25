# Vulnerability Scan Report — `webba-booking-lite` v6.4.19

- Generated: 2026-07-25 02:56:27Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `77d483ada6aabe02b4928efe77dad2b1be5305b040d15266e7fa444409093d27`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wbk-request-manager.php:249` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbk_backend_hide_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax wbk_backend_hide_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/backend/class-wbk-admin-notices.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbk_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/class-freemius.php:25444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25444 +25444 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -82 +82 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ SQLI — `includes/class-wbk-request-manager.php:986` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wbk-request-manager.php
+++ b/includes/class-wbk-request-manager.php
@@ -986 +986 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     if ( $wpdb->query( $wpdb->prepare( "DELETE FROM " . get_option( "wbk_db_prefix", "" ) . "wbk_days_on_off WHERE day = %d and service_id = %d", $curent_day, $service_id ) ) === false ) {
```

### ⚫ SQLI — `includes/class-wbk-request-manager.php:1028` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wbk-request-manager.php
+++ b/includes/class-wbk-request-manager.php
@@ -1028 +1028 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     if ( $wpdb->query( $wpdb->prepare( "DELETE FROM " . get_option( "wbk_db_prefix", "" ) . "wbk_locked_time_slots WHERE time = %d and service_id = %d", $timeslot->get_start(), $service_id ) ) === false ) {
```

---

```
======================================
Round Summary

Target:          webba-booking-lite
Version:         6.4.19
Finding:         broken_access_control via authed-ajax:wbk_backend_hide_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 4
Root Cause:      wp_ajax_wbk_backend_hide_notice -> wbk_backend_hide_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
