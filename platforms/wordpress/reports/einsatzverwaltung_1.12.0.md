# Vulnerability Scan Report — `einsatzverwaltung` v1.12.0

- Generated: 2026-08-17 04:42:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7d34cea0394376080df3c1d611ee912a3bb3eb93d1eaae64285d674b83a9f505`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `Import/Page.php:170` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Import/Page.php
+++ b/Import/Page.php
@@ -170 +170 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo "<h2>{$this->currentAction['name']}</h2>";
```

### 🟡 XSS — `Import/Page.php:225` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Import/Page.php
+++ b/Import/Page.php
@@ -225 +225 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="hidden" name="aktion" value="' . $this->currentSource->getActionAttribute($this->nextAction['slug']) . '" />';
```

### 🔵 HEADER_INJECTION — `Export/Page.php:73` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Export/Page.php
+++ b/Export/Page.php
@@ -73 +73 @@
+                // FIX: strip CR/LF and sanitize before header( $format )
                 header('Content-Disposition: attachment; filename=' . $format->getFilename());
```

### ⚪ XSS — `Export/Page.php:127` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Export/Page.php
+++ b/Export/Page.php
@@ -127 +127 @@
+                    // FIX: esc_html( $format )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo $format->getTitle(); ?>
```

---

```
======================================
Round Summary

Target:          einsatzverwaltung
Version:         1.12.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo "<h2>{$this->currentAction['name']}</h2>";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
