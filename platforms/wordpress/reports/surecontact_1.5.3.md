# Vulnerability Scan Report — `surecontact` v1.5.3

- Generated: 2026-08-03 10:15:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `382d55d7686d645dd3053d55b9c5f6ab4a9d1ac0be0cdb6fd342a263035e70cb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `includes/api-wp/class-integration-rules-api.php:741` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb_delete with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/includes/api-wp/class-integration-rules-api.php
+++ b/includes/api-wp/class-integration-rules-api.php
@@ -741 +741 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		$result = $this->integrations_db->delete( $slug, $item_id, $item_type, $event );
```

### 🟢 OPTIONS_WRITE — `includes/api-wp/class-bulk-sync-api.php:538` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/api-wp/class-bulk-sync-api.php
+++ b/includes/api-wp/class-bulk-sync-api.php
@@ -538 +538 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'surecontact_sync_job_cancelled', $cancelled_jobs );
```

### 🟢 PLUGIN_INSTALL — `includes/api-wp/class-integration-rules-api.php:1200` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/api-wp/class-integration-rules-api.php
+++ b/includes/api-wp/class-integration-rules-api.php
@@ -1200 +1200 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result = activate_plugin( $plugin_file );
```

---

```
======================================
Round Summary

Target:          surecontact
Version:         1.5.3
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $result = $this->integrations_db->delete( $slug, $item_id, $item_type, $event );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
