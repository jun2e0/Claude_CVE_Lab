# Vulnerability Scan Report — `miniorange-secure-mcp-server` v1.4.12

- Generated: 2026-09-18 00:27:43Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `658b514d6f277653b26d4e80aacd4ca9c8ef8cfca41ba32b785c6fc051e739b0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 5 |

## Findings (candidates / confirmed)

### 🟢 CONTENT_DELETE — `includes/common/repositories/class-nhi-store.php:225` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $id)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/includes/common/repositories/class-nhi-store.php
+++ b/includes/common/repositories/class-nhi-store.php
@@ -225 +225 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 $grants_deleted = $wpdb->delete( self::grants_table(), array( 'nhi_id' => $id ) );
```

### 🟢 CONTENT_DELETE — `includes/common/repositories/class-nhi-store.php:723` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $nhi_id)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/includes/common/repositories/class-nhi-store.php
+++ b/includes/common/repositories/class-nhi-store.php
@@ -723 +723 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 $cleared = $wpdb->delete( self::grants_table(), array( 'nhi_id' => (int) $nhi_id ) );
```

### 🟢 CONTENT_DELETE — `includes/common/repositories/class-store.php:446` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $code_hash)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/includes/common/repositories/class-store.php
+++ b/includes/common/repositories/class-store.php
@@ -446 +446 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 $wpdb->delete( self::table( 'codes' ), array( 'code_hash' => $code_hash ) );
```

### 🟢 CONTENT_DELETE — `includes/common/repositories/class-store.php:494` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $token_hash)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/includes/common/repositories/class-store.php
+++ b/includes/common/repositories/class-store.php
@@ -494 +494 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 $wpdb->delete( self::table( 'tokens' ), array( 'token_hash' => $token_hash ) );
```

### 🟢 CONTENT_DELETE — `includes/common/repositories/class-store.php:507` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $parent_hash)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/includes/common/repositories/class-store.php
+++ b/includes/common/repositories/class-store.php
@@ -507 +507 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 $wpdb->delete( self::table( 'tokens' ), array( 'parent_hash' => $parent_hash ) );
```

### 🔶 FILE_UPLOAD — `libraries/abilities/src/packs/core/support/class-post-duplicator.php:596` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in verify_elementor_copy (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          miniorange-secure-mcp-server
Version:         1.4.12
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $grants_deleted = $wpdb->delete( self::grants_table(), array( 'nhi_id' => $id ) 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
