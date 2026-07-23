# Vulnerability Scan Report — `audit-trail` v1.3

- Generated: 2026-07-23 09:15:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5519b19300c5329386db0a494f95dce50cf2fc16c1dc948a6013da666b0e2da1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `view/admin/submenu.php:3` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/view/admin/submenu.php
+++ b/view/admin/submenu.php
@@ -3 +3 @@
+  // FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
   <li><a <?php if (!isset($_GET['sub'])) echo 'class="current"'; ?> href="<?php echo admin_url( 'tools.php?page=audit-trail' ); ?>"><?php _e ('Audit Trail','audit-trail') ?></a><?php echo $trail; ?></li>
```

### ⚪ XSS — `view/admin/submenu.php:4` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/view/admin/submenu.php
+++ b/view/admin/submenu.php
@@ -4 +4 @@
+  // FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
   <li><a <?php if (isset($_GET['sub']) && $_GET['sub'] == 'options') echo 'class="current"'; ?> href="<?php echo admin_url( 'tools.php?page=audit-trail' ); ?>&amp;sub=options"><?php _e ('Options','audit-trail') ?></a><?php echo $trail; ?></li>
```

### ⚪ XSS — `view/admin/submenu.php:5` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/view/admin/submenu.php
+++ b/view/admin/submenu.php
@@ -5 +5 @@
+  // FIX: esc_html( $_GET['sub'] )   /* or esc_attr / wp_kses_post depending on context */
   <li><a <?php if (isset($_GET['sub']) && $_GET['sub'] == 'support') echo 'class="current"'; ?> href="<?php echo admin_url( 'tools.php?page=audit-trail' ); ?>&amp;sub=support"><?php _e ('Support','audit-trail') ?></a></li>
```

## Cross-verified false positives

### ⚫ SQLI — `models/pager.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/pager.php
+++ b/models/pager.php
@@ -109 +109 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT {$wpdb->prefix}audit_trail.*,{$wpdb->users}.user_nicename AS username FROM {$wpdb->prefix}audit_trail LEFT JOIN {$wpdb->users} ON {$wpdb->users}.ID={$wpdb->prefix}audit_trail.user_id ORDER BY ".$orderby.' '.$order." LIMIT %d,%d", ( $this->get_pagenum() - 1 ) * $per_page, $per_page ) );
```

---

```
======================================
Round Summary

Target:          audit-trail
Version:         1.3
Finding:         xss via echo
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      <li><a <?php if (!isset($_GET['sub'])) echo 'class="current"'; ?> href="<?php ec
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
