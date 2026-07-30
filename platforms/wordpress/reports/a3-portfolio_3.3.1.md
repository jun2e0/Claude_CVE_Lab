# Vulnerability Scan Report — `a3-portfolio` v3.3.1

- Generated: 2026-07-29 23:58:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `48e3d5d080ee4793d1a4253a36ff4c9cc9c1e98f1906e575a877530c2a08fa35`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/post-types/a3-portfolio-post-types.php:216` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/post-types/a3-portfolio-post-types.php
+++ b/includes/post-types/a3-portfolio-post-types.php
@@ -216 +216 @@
+				// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<option value="'. $term->slug . '"', ( isset($_GET[$term->taxonomy]) && $_GET[$term->taxonomy] == $term->slug) ? ' selected="selected"' : '','>' . $prefix . $term->name .' (' . $term->count . ')</option>';
```

### 🟢 RCE — `includes/frontend/a3-portfolio-template-functions.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/includes/frontend/a3-portfolio-template-functions.php
+++ b/includes/frontend/a3-portfolio-template-functions.php
@@ -53 +53 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 extract( $args );
```

### 🟢 LFI — `includes/frontend/a3-portfolio-template-functions.php:72` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/frontend/a3-portfolio-template-functions.php
+++ b/includes/frontend/a3-portfolio-template-functions.php
@@ -72 +72 @@
+// FIX: use an allowlist; validate_file($template_file_path) and restrict to a known base dir
 include( $template_file_path );
```

### 🟢 XSS — `includes/frontend/a3-portfolio-template-functions.php:717` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/frontend/a3-portfolio-template-functions.php
+++ b/includes/frontend/a3-portfolio-template-functions.php
@@ -717 +717 @@
+// FIX: esc_html( $item_viewmore )   /* or esc_attr / wp_kses_post depending on context */
 echo $item_viewmore;
```

### ⚪ HEADER_INJECTION — `includes/cookies/class-a3-portfolio-cookies.php:47` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/cookies/class-a3-portfolio-cookies.php
+++ b/includes/cookies/class-a3-portfolio-cookies.php
@@ -47 +47 @@
+			// FIX: strip CR/LF and sanitize before header( $cookie_name )
 			@setcookie($cookie_name, $cookie, $expire, '/');
```

### ⚪ HEADER_INJECTION — `includes/cookies/class-a3-portfolio-cookies.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/cookies/class-a3-portfolio-cookies.php
+++ b/includes/cookies/class-a3-portfolio-cookies.php
@@ -52 +52 @@
+			// FIX: strip CR/LF and sanitize before header( $cookie_name )
 			@setcookie($cookie_name, $cookie, $expire, '/');
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/class-a3-portfolio-ajax.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-a3-portfolio-ajax.php
+++ b/includes/class-a3-portfolio-ajax.php
@@ -236 +236 @@
+// FIX: json_decode($old_attributes) OR unserialize($old_attributes, ['allowed_classes' => false])
 $old_attributes = array_filter( (array) maybe_unserialize( get_post_meta( $post_id, '_portfolio_attributes', true ) ) );
```

---

```
======================================
Round Summary

Target:          a3-portfolio
Version:         3.3.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      echo '<option value="'. $term->slug . '"', ( isset($_GET[$term->taxonomy]) && $_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
