# Vulnerability Scan Report — `assistant` v1.5.5

- Generated: 2026-09-01 04:42:05Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cea23b8d1f551e339cb570bfb24196822d58a743be57057b56760f69f2abaa4f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 5 |
| ⚪ needs_review | 3 |

> Knowledge base has 10 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 CONTENT_DELETE — `backend/src/Controllers/CommentsController.php:164` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_comment`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $state)]: taint reaches wp_delete_comment

**Suggested fix (diff):**

```diff
--- a/backend/src/Controllers/CommentsController.php
+++ b/backend/src/Controllers/CommentsController.php
@@ -164 +164 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 wp_delete_comment( $comment );
```

### 🔵 FILE_DELETE — `backend/src/Controllers/AttachmentsController.php:314` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_delete_attachment, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/backend/src/Controllers/AttachmentsController.php
+++ b/backend/src/Controllers/AttachmentsController.php
@@ -314 +314 @@
+				// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 				wp_delete_attachment( $id );
```

### 🔵 CONTENT_DELETE — `backend/src/Controllers/PostsController.php:398` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_delete_post, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/backend/src/Controllers/PostsController.php
+++ b/backend/src/Controllers/PostsController.php
@@ -398 +398 @@
+					// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 					wp_delete_post( $id );
```

### 🔵 CONTENT_DELETE — `backend/src/Controllers/PostsController.php:400` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_delete_post, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/backend/src/Controllers/PostsController.php
+++ b/backend/src/Controllers/PostsController.php
@@ -400 +400 @@
+					// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 					wp_trash_post( $id );
```

### 🔵 CONTENT_DELETE — `backend/src/Controllers/PostsController.php:453` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/backend/src/Controllers/PostsController.php
+++ b/backend/src/Controllers/PostsController.php
@@ -453 +453 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		wp_delete_post( $id, $force );
```

### 🔵 CONTENT_DELETE — `backend/src/Controllers/TermsController.php:307` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_term`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_delete_term, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/backend/src/Controllers/TermsController.php
+++ b/backend/src/Controllers/TermsController.php
@@ -307 +307 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				wp_delete_term( $id, $term->taxonomy );
```

### ⚪ SQLI — `backend/src/Controllers/Cloud/Libraries/LibraryItemPostController.php:467` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/backend/src/Controllers/Cloud/Libraries/LibraryItemPostController.php
+++ b/backend/src/Controllers/Cloud/Libraries/LibraryItemPostController.php
@@ -467 +467 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( "INSERT INTO {$wpdb->postmeta} (post_id, meta_key, meta_value) values ({$post_id}, '{$meta_key}', '{$value}')" );
```

### ⚪ SQLI — `backend/src/Controllers/PostsController.php:283` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/backend/src/Controllers/PostsController.php
+++ b/backend/src/Controllers/PostsController.php
@@ -283 +283 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( "INSERT INTO {$wpdb->postmeta} (post_id, meta_key, meta_value) values ({$id}, '{$meta_key}', '{$meta_value}')" );
```

### ⚪ RCE — `backend/src/Controllers/TermsController.php:271` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/backend/src/Controllers/TermsController.php
+++ b/backend/src/Controllers/TermsController.php
@@ -271 +271 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $term ) + allowlist
 		$term = call_user_func( $this->transformer, get_term( $id['term_id'], $data['taxonomy'] ) );
```

### 🔶 FILE_UPLOAD — `backend/src/Controllers/PostsExportController.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in export_post (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          assistant
Version:         1.5.5
Finding:         content_delete via wp_delete_comment
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 0
Root Cause:      wp_delete_comment( $comment );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
