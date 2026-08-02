# Vulnerability Scan Report — `revision-control` v2.3.2

- Generated: 2026-08-02 12:31:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d9740796220eb255937d81f8d2b3e7066a154bbce88f7a8d4555ad87a90b2583`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `revision-control.php:717` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/revision-control.php
+++ b/revision-control.php
@@ -717 +717 @@
+			// FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<tr><th style="width: auto;"><label for="options_per-type_' . $post_type . '"> <em>' . $post_type_name . '</em></label></th>';
```

### 🔵 XSS — `revision-control.php:718` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/revision-control.php
+++ b/revision-control.php
@@ -718 +718 @@
+			// FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<td align="left"><select name="options[per-type][' . $post_type . ']" id="options_per-type_' . $post_type . '">';
```

---

```
======================================
Round Summary

Target:          revision-control
Version:         2.3.2
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo '<tr><th style="width: auto;"><label for="options_per-type_' . $post_type .
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
