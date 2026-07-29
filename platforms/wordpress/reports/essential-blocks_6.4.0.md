# Vulnerability Scan Report — `essential-blocks` v6.4.0

- Generated: 2026-07-29 08:17:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7c33309a1e6fffc702913b432195e48ed7eb4c830685b761b3eb9a0148a2461c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| ⚫ likely_false_positive | 4 |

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

### ⚫ FILE_UPLOAD — `includes/Integrations/AI/AI.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Integrations/AI/AI.php
+++ b/includes/Integrations/AI/AI.php
@@ -273 +273 @@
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

---

```
======================================
Round Summary

Target:          essential-blocks
Version:         6.4.0
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 4
Root Cause:      $field_settings = isset( $settings->settings ) ? unserialize( $settings->setting
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
