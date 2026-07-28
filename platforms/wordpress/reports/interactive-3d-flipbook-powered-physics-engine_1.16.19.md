# Vulnerability Scan Report — `interactive-3d-flipbook-powered-physics-engine` v1.16.19

- Generated: 2026-07-28 08:30:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `622423103c726818b17079c672bf0edf06396727f65ad62ec7fe220efedc0a07`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `inc/ajax-get.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $post)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/inc/ajax-get.php
+++ b/inc/ajax-get.php
@@ -49 +49 @@
+// FIX: json_decode($meta[META_PREFIX.'outline']) OR unserialize($meta[META_PREFIX.'outline'], ['allowed_classes' => false])
 'outline'=> isset($meta[META_PREFIX.'outline'][0])? unserialize($meta[META_PREFIX.'outline'][0]): [],
```

### 🟢 DESERIALIZE — `inc/ajax-get.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $post)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/inc/ajax-get.php
+++ b/inc/ajax-get.php
@@ -53 +53 @@
+// FIX: json_decode($meta[META_PREFIX.'controlProps']) OR unserialize($meta[META_PREFIX.'controlProps'], ['allowed_classes' => false])
 'controlProps'=> unserialize(isset($meta[META_PREFIX.'controlProps'][0])? $meta[META_PREFIX.'controlProps'][0]: serialize($def['controlProps'])),
```

### 🟢 PATH_TRAVERSAL — `inc/edit-save.php:241` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $b64)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/inc/edit-save.php
+++ b/inc/edit-save.php
@@ -241 +241 @@
+// FIX: sanitize_file_name( basename( $fn ) ) + base-dir containment check
 file_put_contents($fn, base64_decode($b64));
```

### ⚪ SQLI — `inc/ajax-get.php:17` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/ajax-get.php
+++ b/inc/ajax-get.php
@@ -17 +17 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $posts )   /* never interpolate raw */
       $posts = $wpdb->get_results("
```

---

```
======================================
Round Summary

Target:          interactive-3d-flipbook-powered-physics-engine
Version:         1.16.19
Finding:         deserialize via unserialize
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      'outline'=> isset($meta[META_PREFIX.'outline'][0])? unserialize($meta[META_PREFI
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
