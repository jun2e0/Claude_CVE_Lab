# Vulnerability Scan Report — `so-widgets-bundle` v1.74.1

- Generated: 2026-07-23 02:21:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0bb26e66354c143995dc0aa210b58853166824136b4c441b3f5108416deb384d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 4 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### ⚪ SQLI — `base/inc/actions.php:245` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/base/inc/actions.php
+++ b/base/inc/actions.php
@@ -245 +245 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $query_results )   /* never interpolate raw */
 	$query_results = $wpdb->get_results( $query );
```

### 🟣 BROKEN_ACCESS_CONTROL — `base/inc/actions.php:72` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:so_widgets_preview`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax siteorigin_widget_preview_widget_action() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `base/inc/actions.php:389` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:so_dismiss_widget_teaser`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax siteorigin_widgets_dismiss_widget_action() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `base/inc/installer/siteorigin-installer.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:so_installer_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax installer_status_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `base/inc/installer/inc/admin.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:so_installer_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `base/base.php:444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/base/base.php
+++ b/base/base.php
@@ -444 +444 @@
+	// FIX: esc_html( $postTitle )   /* or esc_attr / wp_kses_post depending on context */
 	echo ! empty( $postTitle ) ? esc_attr( $postTitle ) : esc_html__( '(No Title)', 'so-widgets-bundle' );
```

### ⚫ SQLI — `base/inc/actions.php:344` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/base/inc/actions.php
+++ b/base/inc/actions.php
@@ -344 +344 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $attachment )   /* never interpolate raw */
 			$attachment = $wpdb->get_col( $wpdb->prepare( "SELECT ID FROM $wpdb->posts WHERE guid='%s';", $src ) );
```

---

```
======================================
Round Summary

Target:          so-widgets-bundle
Version:         1.74.1
Finding:         sqli via wpdb->get_results
Status:          needs_review
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      $query_results = $wpdb->get_results( $query );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
