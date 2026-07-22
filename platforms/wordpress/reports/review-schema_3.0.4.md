# Vulnerability Scan Report — `review-schema` v3.0.4

- Generated: 2026-07-22 09:03:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `58c8b725f16af476ae1282d1b234f612b0f2006bb3dda65f5dbf3ce7f31187ac`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `app/Modules/Review/Ajax/ReviewAjax.php:577` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Modules/Review/Ajax/ReviewAjax.php
+++ b/app/Modules/Review/Ajax/ReviewAjax.php
@@ -577 +577 @@
+// FIX: json_decode($multi_criteria) OR unserialize($multi_criteria, ['allowed_classes' => false])
 $multi_criteria = isset( $p_meta['multi_criteria'] ) ? unserialize( $p_meta['multi_criteria'][0] ) : null;
```

### 🟡 DESERIALIZE — `app/Modules/Review/Hooks/ReviewFrontend.php:439` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Modules/Review/Hooks/ReviewFrontend.php
+++ b/app/Modules/Review/Hooks/ReviewFrontend.php
@@ -439 +439 @@
+// FIX: json_decode($multi_criteria) OR unserialize($multi_criteria, ['allowed_classes' => false])
 $multi_criteria = isset( $p_meta['multi_criteria'] ) ? unserialize( $p_meta['multi_criteria'][0] ) : null;
```

### 🟡 DESERIALIZE — `app/Modules/Review/Hooks/ReviewFrontend.php:542` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Modules/Review/Hooks/ReviewFrontend.php
+++ b/app/Modules/Review/Hooks/ReviewFrontend.php
@@ -542 +542 @@
+// FIX: json_decode($multi_criteria) OR unserialize($multi_criteria, ['allowed_classes' => false])
 $multi_criteria = isset( $p_meta['multi_criteria'] ) ? unserialize( $p_meta['multi_criteria'][0] ) : null;
```

### 🔵 FILE_UPLOAD — `app/Modules/Review/Ajax/ReviewAjax.php:380` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Modules/Review/Ajax/ReviewAjax.php
+++ b/app/Modules/Review/Ajax/ReviewAjax.php
@@ -380 +380 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$uploaded         = wp_handle_upload( $file, $upload_overrides );
```

### 🔵 FILE_UPLOAD — `app/Modules/Review/Ajax/ReviewAjax.php:477` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Modules/Review/Ajax/ReviewAjax.php
+++ b/app/Modules/Review/Ajax/ReviewAjax.php
@@ -477 +477 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$uploaded         = wp_handle_upload( $file, $upload_overrides );
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Modules/Review/Ajax/ReviewAjax.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rtrs_image_upload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rtrs_image_upload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Modules/Review/Ajax/ReviewAjax.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rtrs_video_upload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rtrs_video_upload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `app/Modules/Review/Admin/ReviewSettings.php:343` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Modules/Review/Admin/ReviewSettings.php
+++ b/app/Modules/Review/Admin/ReviewSettings.php
@@ -343 +343 @@
+// FIX: json_decode($multi_criteria) OR unserialize($multi_criteria, ['allowed_classes' => false])
 $multi_criteria = isset( $p_meta['multi_criteria'] ) ? unserialize( $p_meta['multi_criteria'][0] ) : null;
```

### ⚫ DESERIALIZE — `app/Modules/Review/Ajax/ReviewAjax.php:852` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Modules/Review/Ajax/ReviewAjax.php
+++ b/app/Modules/Review/Ajax/ReviewAjax.php
@@ -852 +852 @@
+// FIX: json_decode($multi_criteria) OR unserialize($multi_criteria, ['allowed_classes' => false])
 $multi_criteria = isset( $p_meta['multi_criteria'] ) ? unserialize( $p_meta['multi_criteria'][0] ) : null;
```

---

```
======================================
Round Summary

Target:          review-schema
Version:         3.0.4
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 2
Root Cause:      $multi_criteria = isset( $p_meta['multi_criteria'] ) ? unserialize( $p_meta['mul
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
