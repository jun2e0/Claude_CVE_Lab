# Vulnerability Scan Report — `maxbuttons` v9.8.6

- Generated: 2026-07-31 06:48:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b476271120270137bf189daa529992de3dc7553c5afd606270c506742de25c46`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `includes/maxbuttons-button.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/maxbuttons-button.php
+++ b/includes/maxbuttons-button.php
@@ -59 +59 @@
+				// FIX: esc_html( $opened )   /* or esc_attr / wp_kses_post depending on context */
 				<span class='shortcode-expand <?php echo $opened ?>'><h4><?php _e("How to make your life easier","maxbuttons"); ?>
```

### ⚫ XSS — `includes/maxbuttons-button.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/maxbuttons-button.php
+++ b/includes/maxbuttons-button.php
@@ -60 +60 @@
+							// FIX: esc_html( $_GET['copied'] )   /* or esc_attr / wp_kses_post depending on context */
 							<span class="dashicons-before <?php echo (isset($_GET['copied'])) ? 'dashicons-arrow-up' : 'dashicons-arrow-down' ?>"></span>
```

### ⚫ XSS — `includes/maxbuttons-button.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/maxbuttons-button.php
+++ b/includes/maxbuttons-button.php
@@ -65 +65 @@
+				// FIX: esc_html( $opened )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="expanded" <?php echo ($opened == 'open') ? 'style="display:inline-block;"' : '' ?>>
```

---

```
======================================
Round Summary

Target:          maxbuttons
Version:         9.8.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
