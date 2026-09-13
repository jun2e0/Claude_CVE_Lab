# Vulnerability Scan Report — `essential-blocks` v6.4.3

- Generated: 2026-09-13 08:34:40Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `07cb533ec0a5b48bdf76669aa4c56529dff8bf0799f5534e2c07cf17646fed53`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/Integrations/Form.php:52` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Integrations/Form.php
+++ b/includes/Integrations/Form.php
@@ -52 +52 @@
+// FIX: json_decode($field_settings) OR unserialize($field_settings, ['allowed_classes' => false])
 $field_settings = isset( $settings->settings ) ? unserialize( $settings->settings ) : [  ];
```

### 🟡 DESERIALIZE — `includes/Integrations/Form.php:87` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Integrations/Form.php
+++ b/includes/Integrations/Form.php
@@ -87 +87 @@
+// FIX: json_decode($form_fields) OR unserialize($form_fields, ['allowed_classes' => false])
 $form_fields = unserialize( $settings->fields );
```

### 🟡 DESERIALIZE — `includes/Integrations/Form.php:100` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Integrations/Form.php
+++ b/includes/Integrations/Form.php
@@ -100 +100 @@
+// FIX: json_decode($formSettings) OR unserialize($formSettings, ['allowed_classes' => false])
 $formSettings = unserialize( $settings->form_options );
```

### 🟡 DESERIALIZE — `includes/Integrations/Form.php:111` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Integrations/Form.php
+++ b/includes/Integrations/Form.php
@@ -111 +111 @@
+// FIX: json_decode($form_fields) OR unserialize($form_fields, ['allowed_classes' => false])
 $form_fields = unserialize( $settings->fields );
```

### 🟢 OPTIONS_WRITE — `includes/Dependencies/Notice/Utils/Storage.php:31` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $key/$value)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/includes/Dependencies/Notice/Utils/Storage.php
+++ b/includes/Dependencies/Notice/Utils/Storage.php
@@ -31 +31 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_site_option( $key, $value );
```

### 🟢 OPTIONS_WRITE — `includes/Utils/Settings.php:25` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $key/$value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Utils/Settings.php
+++ b/includes/Utils/Settings.php
@@ -25 +25 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( $key, $value );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/Dependencies/Insights.php:513` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=siteId, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Dependencies/Insights.php:808` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=wpins_deactivation_reason_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Dependencies/Insights.php:812` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=wpins_deactivation_details_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/Admin/Admin.php:964` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Admin.php
+++ b/includes/Admin/Admin.php
@@ -964 +964 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload = wp_upload_bits( $filename, null, $image_body );
```

### ⚫ FILE_UPLOAD — `includes/Integrations/AI/AI.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Integrations/AI/AI.php
+++ b/includes/Integrations/AI/AI.php
@@ -292 +292 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload = wp_upload_bits( $filename, null, $image_body );
```

### ⚫ DESERIALIZE — `includes/Integrations/Form.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Integrations/Form.php
+++ b/includes/Integrations/Form.php
@@ -205 +205 @@
+// FIX: json_decode($response[ 'fields' ]) OR unserialize($response[ 'fields' ], ['allowed_classes' => false])
 $response[ 'fields' ] = (object) unserialize( $result->fields );
```

### ⚫ DESERIALIZE — `includes/Integrations/Form.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Integrations/Form.php
+++ b/includes/Integrations/Form.php
@@ -211 +211 @@
+// FIX: json_decode($response[ 'settings' ]) OR unserialize($response[ 'settings' ], ['allowed_classes' => false])
 $response[ 'settings' ] = (object) unserialize( $result->settings );
```

### ⚫ PHP_OBJECT_INJECTION — `includes/Core/Block.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          essential-blocks
Version:         6.4.3
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 5
Root Cause:      $field_settings = isset( $settings->settings ) ? unserialize( $settings->setting
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
