# Vulnerability Scan Report — `unreal-flipbook-addon-for-visual-composer` v1.16.20

- Generated: 2026-08-19 05:35:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e58f6a9ac75792b0eca66cc6c72e94db5948739d0ee24dba4d049fa8303a9e74`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `inc/ajax-post.php:38` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/ajax-post.php
+++ b/inc/ajax-post.php
@@ -38 +38 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option(META_PREFIX.'book_control_props', serialize($props));
```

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

Target:          unreal-flipbook-addon-for-visual-composer
Version:         1.16.20
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      update_option(META_PREFIX.'book_control_props', serialize($props));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
