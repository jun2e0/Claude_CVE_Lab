# Vulnerability Scan Report — `press-permit-core` v4.9.1

- Generated: 2026-11-09 10:43:52Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `daf8ca71efd9f844efb8b6ef688a7840c95ba9994770e05bd14de0e704baf5b5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 10 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SQLI — `classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php:66` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php
+++ b/classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php
@@ -66 +66 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results(
```

### 🟡 SQLI — `classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php:131` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php
+++ b/classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php
@@ -131 +131 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results(
```

### 🟡 SQLI — `classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php:187` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php
+++ b/classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php
@@ -187 +187 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 if ($row = $wpdb->get_row(
```

### 🟡 SQLI — `classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php:265` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php
+++ b/classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php
@@ -265 +265 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 foreach ($results = $wpdb->get_results(
```

### 🟡 SQLI — `classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php:324` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php
+++ b/classes/PublishPress/Permissions/UI/AgentPermissionsAjax.php
@@ -324 +324 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 foreach ($results = $wpdb->get_results(
```

### 🟢 XSS — `classes/PublishPress/Permissions/UI/ItemsMetabox.php:220` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/PublishPress/Permissions/UI/ItemsMetabox.php
+++ b/classes/PublishPress/Permissions/UI/ItemsMetabox.php
@@ -220 +220 @@
+// FIX: esc_html( $search_results )   /* or esc_attr / wp_kses_post depending on context */
 echo walk_nav_menu_tree(array_map([__CLASS__, 'setup_nav_menu_item'], $search_results), 0, (object)$args);
```

## Cross-verified false positives

### ⚫ LFI — `modules/presspermit-collaboration/classes/Permissions/Collab/REST_Workarounds.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/presspermit-collaboration/classes/Permissions/Collab/REST_Workarounds.php
+++ b/modules/presspermit-collaboration/classes/Permissions/Collab/REST_Workarounds.php
@@ -75 +75 @@
+            // FIX: use an allowlist; validate_file($payload_vars) and restrict to a known base dir
             $payload_vars = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `modules/presspermit-collaboration/classes/Permissions/Collab/XmlRpc.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/presspermit-collaboration/classes/Permissions/Collab/XmlRpc.php
+++ b/modules/presspermit-collaboration/classes/Permissions/Collab/XmlRpc.php
@@ -9 +9 @@
+            // FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
             $raw_post_data = file_get_contents('php://input');
```

### ⚫ LFI — `modules/presspermit-collaboration/classes/Permissions/CollabHooks.php:646` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/presspermit-collaboration/classes/Permissions/CollabHooks.php
+++ b/modules/presspermit-collaboration/classes/Permissions/CollabHooks.php
@@ -646 +646 @@
+            // FIX: use an allowlist; validate_file($payload_vars) and restrict to a known base dir
             $payload_vars = json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          press-permit-core
Version:         4.9.1
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 3
Root Cause:      $results = $wpdb->get_results(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
