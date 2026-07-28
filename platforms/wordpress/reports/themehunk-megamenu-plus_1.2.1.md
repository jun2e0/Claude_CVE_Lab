# Vulnerability Scan Report — `themehunk-megamenu-plus` v1.2.1

- Generated: 2026-07-28 23:29:32Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `249874d7da40486775e5cdfd3e3a7042170c4fda59f34577fa83d12dc7796fc3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 11 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `inc/megamenu-base.php:224` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/megamenu-base.php
+++ b/inc/megamenu-base.php
@@ -224 +224 @@
+// FIX: json_decode($get_layout) OR unserialize($get_layout, ['allowed_classes' => false])
 $get_layout = (array) maybe_unserialize( get_post_meta($menu_item_id, 'themehunk_megamenu_layout', true));
```

### 🟡 DESERIALIZE — `inc/megamenu-base.php:446` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/megamenu-base.php
+++ b/inc/megamenu-base.php
@@ -446 +446 @@
+// FIX: json_decode($old_settings) OR unserialize($old_settings, ['allowed_classes' => false])
 $old_settings = (array) maybe_unserialize( get_post_meta($menu_item_id, 'themehunk_megamenu_builder_options', true));
```

### 🟡 DESERIALIZE — `inc/megamenu-base.php:490` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/megamenu-base.php
+++ b/inc/megamenu-base.php
@@ -490 +490 @@
+// FIX: json_decode($updated_data) OR unserialize($updated_data, ['allowed_classes' => false])
 $updated_data = (array) maybe_unserialize( get_post_meta($menu_item_id, 'themehunk_megamenu_builder_options', true));
```

### 🟡 DESERIALIZE — `inc/megamenu-base.php:535` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/megamenu-base.php
+++ b/inc/megamenu-base.php
@@ -535 +535 @@
+// FIX: json_decode($old_settings) OR unserialize($old_settings, ['allowed_classes' => false])
 $old_settings = (array) maybe_unserialize(get_post_meta($menu_item_id, 'themehunk_megamenu_builder_options', true));
```

### 🟡 DESERIALIZE — `inc/megamenu-base.php:542` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/megamenu-base.php
+++ b/inc/megamenu-base.php
@@ -542 +542 @@
+// FIX: json_decode($updated_data) OR unserialize($updated_data, ['allowed_classes' => false])
 $updated_data = (array) maybe_unserialize(get_post_meta($menu_item_id, 'themehunk_megamenu_builder_options', true));
```

### 🟡 DESERIALIZE — `inc/megamenu-widgets.php:361` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/megamenu-widgets.php
+++ b/inc/megamenu-widgets.php
@@ -361 +361 @@
+// FIX: json_decode($get_layout) OR unserialize($get_layout, ['allowed_classes' => false])
 $get_layout = maybe_unserialize(get_post_meta($menu_item_id, 'themehunk_megamenu_layout', true));
```

### 🟡 DESERIALIZE — `inc/megamenu-widgets.php:384` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/megamenu-widgets.php
+++ b/inc/megamenu-widgets.php
@@ -384 +384 @@
+// FIX: json_decode($get_layout) OR unserialize($get_layout, ['allowed_classes' => false])
 $get_layout     = maybe_unserialize(get_post_meta($menu_item_id, 'themehunk_megamenu_layout', true));
```

### 🟡 DESERIALIZE — `inc/megamenu-widgets.php:411` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/megamenu-widgets.php
+++ b/inc/megamenu-widgets.php
@@ -411 +411 @@
+// FIX: json_decode($get_layout) OR unserialize($get_layout, ['allowed_classes' => false])
 $get_layout = maybe_unserialize(get_post_meta($menu_item_id, 'themehunk_megamenu_layout', true));
```

### 🟡 DESERIALIZE — `inc/megamenu-widgets.php:448` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/megamenu-widgets.php
+++ b/inc/megamenu-widgets.php
@@ -448 +448 @@
+// FIX: json_decode($get_layout) OR unserialize($get_layout, ['allowed_classes' => false])
 $get_layout = maybe_unserialize(get_post_meta($menu_item_id, 'themehunk_megamenu_layout', true));
```

### 🟡 DESERIALIZE — `inc/megamenu-widgets.php:501` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/megamenu-widgets.php
+++ b/inc/megamenu-widgets.php
@@ -501 +501 @@
+// FIX: json_decode($get_layout) OR unserialize($get_layout, ['allowed_classes' => false])
 $get_layout = maybe_unserialize(get_post_meta($menu_item_id, 'themehunk_megamenu_layout', true));
```

### 🟡 DESERIALIZE — `inc/megamenu-widgets.php:532` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/megamenu-widgets.php
+++ b/inc/megamenu-widgets.php
@@ -532 +532 @@
+// FIX: json_decode($old_layout) OR unserialize($old_layout, ['allowed_classes' => false])
 $old_layout = (array) maybe_unserialize( get_post_meta($menu_item_id, 'themehunk_megamenu_layout', true));
```

---

```
======================================
Round Summary

Target:          themehunk-megamenu-plus
Version:         1.2.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      $get_layout = (array) maybe_unserialize( get_post_meta($menu_item_id, 'themehunk
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
