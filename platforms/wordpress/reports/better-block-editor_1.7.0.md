# Vulnerability Scan Report — `better-block-editor` v1.7.0

- Generated: 2026-07-25 15:30:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7e40e10b9aa39d54c6d0d5b49a69db1d8b9e02c416e69c40fe9305ce9d429094`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### ⚪ LFI — `Modules/DesignSystemParts/Module.php:134` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Modules/DesignSystemParts/Module.php
+++ b/Modules/DesignSystemParts/Module.php
@@ -134 +134 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = json_decode( file_get_contents( __DIR__ . '/design-system.json' ), true );
```

## Cross-verified false positives

### ⚫ XSS — `admin/templates/demo-content/page-step2.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/templates/demo-content/page-step2.php
+++ b/admin/templates/demo-content/page-step2.php
@@ -26 +26 @@
+	// FIX: esc_html( $action_builder )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post( $action_builder->get_error() );
```

### ⚫ XSS — `admin/templates/demo-content/page-step2.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/templates/demo-content/page-step2.php
+++ b/admin/templates/demo-content/page-step2.php
@@ -33 +33 @@
+	// FIX: esc_html( $action_builder )   /* or esc_attr / wp_kses_post depending on context */
 	<?php echo wp_kses_post( $action_builder->get_starting_text() ); ?>
```

---

```
======================================
Round Summary

Target:          better-block-editor
Version:         1.7.0
Finding:         lfi via file_get_contents
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      $data = json_decode( file_get_contents( __DIR__ . '/design-system.json' ), true 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
