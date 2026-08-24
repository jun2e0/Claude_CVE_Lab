# Vulnerability Scan Report — `posts-table-filterable` v1.0.7

- Generated: 2026-08-24 10:57:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b4bf21d076c377455f4a3c29343e83748c50ec5c23d1b94c3b996ad56fc8d3b2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 18 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 18 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟡 XSS — `classes/columns.php:334` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/columns.php
+++ b/classes/columns.php
@@ -334 +334 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo TABLEON_HELPER::render_html('views/table.php', array(
```

### 🔵 CONTENT_DELETE — `classes/vocabulary.php:272` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wpdb_delete, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/vocabulary.php
+++ b/classes/vocabulary.php
@@ -272 +272 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         $this->db->delete($this->db_table, ['id' => intval($_REQUEST['id'])]);
```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tableon_get_table_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler get_table_data() reads/renders post content or meta, writes option/meta/user/post, dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tableon_get_smth`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler get_smth() reads/renders post content or meta, writes option/meta/user/post, dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_get_table_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_table_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_get_smth`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_smth() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:82` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_import_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax import_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/columns.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_save_table_column_field`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_column_field() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/columns.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_delete_table_column`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/filter-fields-options.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_save_filter_field_option`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/settings.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_save_settings_field`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/tables-meta.php:84` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_create_meta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax create() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/tables-meta.php:85` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_delete_table_meta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/tables.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_create_table`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax create() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/tables.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_delete_table`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/tables.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_clone_table`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax clone() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/vocabulary.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_save_vocabulary_field`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/vocabulary.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_create_vocabulary_field`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax create() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/vocabulary.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_delete_vocabulary_field`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/rate_alert.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tableon_manage_alert`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax manage_alert() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `lib/rate_alert.php:119` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler manage_alert is [NO-GUARD | CRITICAL] with guard=wp_ajax_tableon_manage_alert and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `classes/columns.php:456` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/columns.php
+++ b/classes/columns.php
@@ -456 +456 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die(json_encode($this->get_table_columns_data(intval($_REQUEST['post_id']), false)));
```

### ⚫ XSS — `classes/columns.php:467` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/columns.php
+++ b/classes/columns.php
@@ -467 +467 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die(json_encode($this->get_table_columns_data(intval($_REQUEST['post_id']), false)));
```

### ⚫ XSS — `classes/settings.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/settings.php
+++ b/classes/settings.php
@@ -61 +61 @@
+                    // FIX: esc_html( $_REQUEST['table_id'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo self::get_table_custom_css(intval($_REQUEST['table_id']));
```

### ⚫ PHP_OBJECT_INJECTION — `index.php:1037` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=shortcode_args_set, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `index.php:1098` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=predefinition, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          posts-table-filterable
Version:         1.0.7
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      21  FalsePositives(x-verified): 5
Root Cause:      echo TABLEON_HELPER::render_html('views/table.php', array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
