# Vulnerability Scan Report — `wpjam-basic` v7.0.3

- Generated: 2026-07-25 15:23:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `184bcd6b9f4243b05ce231ced1497c5a689040a16f4beb17d9b9845d2f62e920`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-wpjam-core.php:383` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpjam-core.php
+++ b/includes/class-wpjam-core.php
@@ -383 +383 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wpjam_field([
```

### 🟢 XSS — `includes/class-wpjam-list-table.php:464` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wpjam-list-table.php
+++ b/includes/class-wpjam-list-table.php
@@ -464 +464 @@
+// FIX: esc_html( $head )   /* or esc_attr / wp_kses_post depending on context */
 echo wpjam_tag('table', ['widefat striped'])->append([[$head, 'thead'], [$items, 'tbody'], [$head, 'tfoot']]);
```

### 🟢 XSS — `public/wpjam-functions.php:872` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $field)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/wpjam-functions.php
+++ b/public/wpjam-functions.php
@@ -872 +872 @@
+// FIX: esc_html( $echo )   /* or esc_attr / wp_kses_post depending on context */
 $echo	= wpjam_pull($field, 'echo') ?? wpjam_pull($args, 'echo');
```

### 🟢 XSS — `public/wpjam-route.php:241` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $value)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/wpjam-route.php
+++ b/public/wpjam-route.php
@@ -241 +241 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo $value;
```

### ⚪ LFI — `includes/class-wpjam-api.php:870` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpjam-api.php
+++ b/includes/class-wpjam-api.php
@@ -870 +870 @@
+		// FIX: use an allowlist; validate_file($vars) and restrict to a known base dir
 		foreach(wpjam_pull($vars, ['include', 'exclude']) as $k => $v){
```

### ⚪ PATH_TRAVERSAL — `includes/class-wpjam-api.php:1010` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpjam-api.php
+++ b/includes/class-wpjam-api.php
@@ -1010 +1010 @@
+		// FIX: sanitize_file_name( basename( $data ) ) + base-dir containment check
 		foreach($data ?? scandir($dir) as $k => $v){
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `components/wpjam-enhance.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/components/wpjam-enhance.php
+++ b/components/wpjam-enhance.php
@@ -33 +33 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $no_cat, home_url() ) )
 			$no_cat ?  ['template_redirect', fn()=> wp_redirect(site_url(substr($_SERVER['REQUEST_URI'], 10)), 301)] : ''
```

### ⚫ LFI — `includes/class-wpjam-api.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wpjam-api.php
+++ b/includes/class-wpjam-api.php
@@ -282 +282 @@
+				// FIX: use an allowlist; validate_file($v) and restrict to a known base dir
 				$v		= file_get_contents('php://input');
```

### ⚫ XSS — `public/wpjam-utils.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $data)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/wpjam-utils.php
+++ b/public/wpjam-utils.php
@@ -149 +149 @@
+	// FIX: esc_html( $jsonp )   /* or esc_attr / wp_kses_post depending on context */
 	echo $jsonp ? '/**/'.$_GET['_jsonp'].'('.$data.')' : $data; exit;
```

### ⚫ XSS — `includes/class-wpjam-api.php:1359` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpjam-api.php
+++ b/includes/class-wpjam-api.php
@@ -1359 +1359 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo str_replace('fieldset', 'span', wpjam_fields(wpjam_map(maybe_callback($this->widget_options['fields']), fn($v, $k)=> $v+[
```

---

```
======================================
Round Summary

Target:          wpjam-basic
Version:         7.0.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 4
Root Cause:      echo wpjam_field([
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
