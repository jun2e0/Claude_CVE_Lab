# Vulnerability Scan Report — `instawp-connect` v0.1.3.6

- Generated: 2026-07-25 09:59:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7f3f737bafbdb60492bb0258d6325f5c2f3a3b7deb3b556af6cf07ccb3527c50`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 8 |
| 🟣 authz_review | 12 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `iwp-serve/index.php:508` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -508 +508 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $current_row )   /* never interpolate raw */
 		$current_row    = $tracking_db->get_row( 'iwp_db_sent', array( 'table_name_hash' => $confirmed_table_hash ) );
```

### 🟡 XSS — `iwp-dest/index.php:472` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/iwp-dest/index.php
+++ b/iwp-dest/index.php
@@ -472 +472 @@
+// FIX: esc_html( $file_save_path )   /* or esc_attr / wp_kses_post depending on context */
 echo "Couldn't extract $file_save_path.zip.\n";
```

### 🟡 SQLI — `iwp-serve/index.php:216` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -216 +216 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row        = $tracking_db->get_row( 'iwp_files_sent', array( 'filepath_hash' => $filepath_hash ) );
```

### 🟡 SQLI — `iwp-serve/index.php:269` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -269 +269 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $unsent_files_query_res )   /* never interpolate raw */
 $unsent_files_query_res = $tracking_db->query( "SELECT id,filepath,size FROM iwp_files_sent WHERE sent = 0 and size < " . MAX_ZIP_SIZE . " ORDER by size LIMIT " . BATCH_ZIP_SIZE );
```

### 🟡 SQLI — `iwp-serve/index.php:289` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -289 +289 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row = $tracking_db->get_row( 'iwp_files_sent', array( 'sent' => '0' ) );
```

### 🟡 SQLI — `iwp-serve/index.php:348` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -348 +348 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row        = $tracking_db->get_row( 'iwp_files_sent', array( 'filepath_hash' => $filepath_hash ) );
```

### 🟡 SQLI — `iwp-serve/index.php:561` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -561 +561 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $create_result )   /* never interpolate raw */
 $create_result = $tracking_db->query( "SHOW CREATE TABLE `$tbl`" );
```

### 🟡 SQLI — `iwp-serve/index.php:671` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -671 +671 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $curr_table_info )   /* never interpolate raw */
 $curr_table_info      = $tracking_db->get_row( 'iwp_db_sent', array( 'table_name_hash' => hash( 'sha256', $curr_table_name ) ) );
```

### 🟡 SQLI — `migrate/templates/debug/db-table.php:11` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/migrate/templates/debug/db-table.php
+++ b/migrate/templates/debug/db-table.php
@@ -11 +11 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results    = $wpdb->get_results( "SELECT * FROM {$table_name} LIMIT {$offset}, {$count}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
```

### ⚪ HEADER_INJECTION — `iwp-dest/index.php:123` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/iwp-dest/index.php
+++ b/iwp-dest/index.php
@@ -123 +123 @@
+	// FIX: strip CR/LF and sanitize before header( $file_relative_path )
 	header( 'x-iwp-message: Can\'t open input file stream. ' . $file_relative_path );
```

### ⚪ HEADER_INJECTION — `iwp-dest/index.php:620` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/iwp-dest/index.php
+++ b/iwp-dest/index.php
@@ -620 +620 @@
+// FIX: strip CR/LF and sanitize before header( $file_relative_path )
 header( 'x-iwp-message: Success! ' . $file_relative_path );
```

### ⚪ HEADER_INJECTION — `iwp-serve/index.php:16` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -16 +16 @@
+	// FIX: strip CR/LF and sanitize before header( $_POST )
 	header( 'x-iwp-message: The migration key from fetch script is empty 222. All received data: ' . json_encode( $_POST ) );
```

### ⚪ HEADER_INJECTION — `iwp-serve/index.php:462` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -462 +462 @@
+		// FIX: strip CR/LF and sanitize before header( $sent_filename )
 		header( 'x-iwp-message: Empty zip(sent_filename) provided, Received the name as: ' . $sent_filename );
```

### ⚪ HEADER_INJECTION — `iwp-serve/index.php:468` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -468 +468 @@
+		// FIX: strip CR/LF and sanitize before header( $checksum )
 		header( 'x-iwp-message: Empty zip(checksum) provided, Received checksum: ' . $checksum );
```

### ⚪ HEADER_INJECTION — `iwp-serve/index.php:476` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -476 +476 @@
+		// FIX: strip CR/LF and sanitize before header( $sent_filename )
 		header( 'x-iwp-message: Could not reset the sent status for: ' . $sent_filename . ' with checksum: ' . $checksum );
```

### ⚪ HEADER_INJECTION — `iwp-serve/index.php:481` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/iwp-serve/index.php
+++ b/iwp-serve/index.php
@@ -481 +481 @@
+	// FIX: strip CR/LF and sanitize before header( $sent_filename )
 	header( 'x-iwp-message: Reset the sent status for: ' . $sent_filename . ' with checksum: ' . $checksum );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-instawp-ajax.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_save_management_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_management_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-instawp-ajax.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_get_large_files`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_large_files() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-instawp-ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_migrate_init`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax migrate_init() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-instawp-ajax.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_migrate_progress`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax migrate_progress() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-instawp-ajax.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_skip_item`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax skip_item() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-instawp-ajax.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_change_plan`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax change_plan() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-instawp-ajax.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_update_plugin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_plugin() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `migrate/class-instawp-migrate.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_update_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/sync/class-instawp-sync-ajax.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_is_event_syncing`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax is_event_syncing() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/sync/class-instawp-sync-ajax.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_sync_changes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sync_changes() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/sync/class-instawp-sync-ajax.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_get_events_summary`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_events_summary() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/sync/class-instawp-sync-ajax.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:instawp_calculate_events`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax calculate_events() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `iwp-dest/index.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/iwp-dest/index.php
+++ b/iwp-dest/index.php
@@ -120 +120 @@
+// FIX: use an allowlist; validate_file($file_input_stream) and restrict to a known base dir
 $file_input_stream = fopen( 'php://input', 'rb' );
```

---

```
======================================
Round Summary

Target:          instawp-connect
Version:         0.1.3.6
Finding:         sqli via wpdb->get_row
Status:          likely_true_positive
Candidates:      28  FalsePositives(x-verified): 1
Root Cause:      $current_row    = $tracking_db->get_row( 'iwp_db_sent', array( 'table_name_hash'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
