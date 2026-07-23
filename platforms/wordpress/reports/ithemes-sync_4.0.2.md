# Vulnerability Scan Report — `ithemes-sync` v4.0.2

- Generated: 2026-07-23 13:35:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `084da90688f8552db0a0a47f00cf3c02e495b9bbcc3e9500f5d1fa614548ec29`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ XSS — `lib/updater/settings-page.php:1047` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/updater/settings-page.php
+++ b/lib/updater/settings-page.php
@@ -1047 +1047 @@
+							// FIX: esc_html( $redirect )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="redirect" value="<?php echo esc_attr( $redirect ); ?>" />
```

### ⚫ XSS — `lib/updater/settings-page.php:1095` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/updater/settings-page.php
+++ b/lib/updater/settings-page.php
@@ -1095 +1095 @@
+		// FIX: esc_html( $redirect )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input id="ithemes-updater-redirect-to-url" type="hidden" value="' . esc_attr( $redirect ) . '" />' . "\n";
```

### ⚫ XSS — `lib/updater/settings-page.php:1232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/updater/settings-page.php
+++ b/lib/updater/settings-page.php
@@ -1232 +1232 @@
+		// FIX: esc_html( $redirect )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input id="ithemes-updater-redirect-to-url" type="hidden" value="' . esc_attr( $redirect ) . '" />' . "\n";
```

---

```
======================================
Round Summary

Target:          ithemes-sync
Version:         4.0.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
