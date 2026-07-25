# Vulnerability Scan Report — `internal-linking-of-related-contents` v1.2.6

- Generated: 2026-07-25 13:53:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f84330e9f58b71fc38450cc1560d763a7f382aefbf68e3a550de07ff7e04de1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🔵 LFI — `core/includes/class-panel.php:456` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/includes/class-panel.php
+++ b/core/includes/class-panel.php
@@ -456 +456 @@
+					// FIX: use an allowlist; validate_file($options) and restrict to a known base dir
 					$options = unserialize(file_get_contents($_FILES["ilrc_upload_file"]["tmp_name"]));
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `core/includes/class-panel.php:456` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/includes/class-panel.php
+++ b/core/includes/class-panel.php
@@ -456 +456 @@
+					// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 					$options = unserialize(file_get_contents($_FILES["ilrc_upload_file"]["tmp_name"]));
```

### ⚫ XSS — `core/includes/class-metaboxes.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/class-metaboxes.php
+++ b/core/includes/class-metaboxes.php
@@ -83 +83 @@
+                                // FIX: esc_html( $value['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <label for="<?php echo esc_attr($value['id']); ?>"><?php echo esc_html($value['label']); ?></label>
```

### ⚫ XSS — `core/includes/class-metaboxes.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/class-metaboxes.php
+++ b/core/includes/class-metaboxes.php
@@ -89 +89 @@
+                                // FIX: esc_html( $value['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input <?php echo (ilrc_postmeta($value['id']) == TRUE) ? 'checked' : '';?> class="on-off" type="checkbox" name="<?php echo esc_attr($value['id']); ?>" id="<?php echo esc_attr($value['id']); ?>" >
```

### ⚫ XSS — `core/includes/class-metaboxes.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/class-metaboxes.php
+++ b/core/includes/class-metaboxes.php
@@ -92 +92 @@
+								// FIX: esc_html( $value['description'] )   /* or esc_attr / wp_kses_post depending on context */
 								<span class="ilrc_metabox_description"><?php echo esc_html($value['description']); ?></span>
```

### ⚫ XSS — `core/includes/class-panel.php:579` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/class-panel.php
+++ b/core/includes/class-panel.php
@@ -579 +579 @@
+								// FIX: esc_html( $ilrcForm )   /* or esc_attr / wp_kses_post depending on context */
 								echo $ilrcForm->htmlList('ul', FALSE, $plugin_slug . 'navigation', $element['item'], esc_attr($_GET['tab']));
```

### ⚫ XSS — `core/includes/class-panel.php:611` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/class-panel.php
+++ b/core/includes/class-panel.php
@@ -611 +611 @@
+										// FIX: esc_html( $ilrcForm )   /* or esc_attr / wp_kses_post depending on context */
 										echo $ilrcForm->formStart('post', '?page=ilrc_panel&tab=' . sanitize_text_field(wp_unslash($_GET['tab'])) );
```

---

```
======================================
Round Summary

Target:          internal-linking-of-related-contents
Version:         1.2.6
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 6
Root Cause:      $options = unserialize(file_get_contents($_FILES["ilrc_upload_file"]["tmp_name"]
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
