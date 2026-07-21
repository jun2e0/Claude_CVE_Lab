# Vulnerability Scan Report — `gg-woo-feed` v1.4.0

- Generated: 2026-07-17 11:37:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6e721458e2de3eaaf5e14b2f1a67315784df20a35e476e9f5e771788edce5b25`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `inc/Admin/Admin.php:296` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Admin.php
+++ b/inc/Admin/Admin.php
@@ -296 +296 @@
+// FIX: json_decode($feed_info) OR unserialize($feed_info, ['allowed_classes' => false])
 $feed_info = maybe_unserialize( get_option( $feed_name ) );
```

### 🟡 DESERIALIZE — `inc/Admin/Controller/Feed.php:103` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Controller/Feed.php
+++ b/inc/Admin/Controller/Feed.php
@@ -103 +103 @@
+// FIX: json_decode($feed_option) OR unserialize($feed_option, ['allowed_classes' => false])
 $feed_option = maybe_unserialize( get_option( $feed ) );
```

### 🟡 DESERIALIZE — `inc/Admin/view/edit-feed.php:6` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/view/edit-feed.php
+++ b/inc/Admin/view/edit-feed.php
@@ -6 +6 @@
+// FIX: json_decode($feed_info) OR unserialize($feed_info, ['allowed_classes' => false])
 $feed_info = maybe_unserialize( get_option( $feed_name ) );
```

### 🔵 DESERIALIZE — `inc/Core/ajax-functions.php:394` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Both engines agree input reaches maybe_unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Core/ajax-functions.php
+++ b/inc/Core/ajax-functions.php
@@ -394 +394 @@
+		// FIX: json_decode($feed_info) OR unserialize($feed_info, ['allowed_classes' => false])
 		$feed_info           = maybe_unserialize( get_option( sanitize_text_field( $_POST['feed_name'] ) ) );
```

---

```
======================================
Round Summary

Target:          gg-woo-feed
Version:         1.4.0
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $feed_info = maybe_unserialize( get_option( $feed_name ) );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
