# Vulnerability Scan Report — `newspack-newsletters` v3.37.1

- Generated: 2026-07-25 05:15:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f49c288db4fbe8f4c772cef28f998879287d117a716d2b05343770a902e6f485`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 PATH_TRAVERSAL — `includes/tracking/class-pixel.php:476` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/tracking/class-pixel.php
+++ b/includes/tracking/class-pixel.php
@@ -476 +476 @@
+		// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 		file_put_contents( $file, $id . "|" . $tid . "|" . $email_address . PHP_EOL, FILE_APPEND );
```

### 🟡 XSS — `src/blocks/subscribe/index.php:297` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/blocks/subscribe/index.php
+++ b/src/blocks/subscribe/index.php
@@ -297 +297 @@
+// FIX: esc_html( $subscribed )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo $subscribed ? \wp_kses_post( $attrs['successMessage'] ) : \esc_html( $message ); ?></p>
```

---

```
======================================
Round Summary

Target:          newspack-newsletters
Version:         3.37.1
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      file_put_contents( $file, $id . "|" . $tid . "|" . $email_address . PHP_EOL, FIL
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
