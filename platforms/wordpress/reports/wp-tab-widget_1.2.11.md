# Vulnerability Scan Report — `wp-tab-widget` v1.2.11

- Generated: 2026-08-06 06:50:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9a683853bf1df47df8840d554e6cfb1889d97b97ca928738ee923a2a6c01838d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wp-tab-widget.php:385` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-tab-widget.php
+++ b/wp-tab-widget.php
@@ -385 +385 @@
+// FIX: esc_html( $thumb_size )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wpt_thumbnail wpt_thumb_<?php echo $thumb_size; ?>">
```

### 🟠 XSS — `wp-tab-widget.php:390` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-tab-widget.php
+++ b/wp-tab-widget.php
@@ -390 +390 @@
+// FIX: esc_html( $thumb_size )   /* or esc_attr / wp_kses_post depending on context */
 <img src="<?php echo plugins_url( 'img/' . $thumb_size . 'thumb.png', __FILE__ ); ?>" alt="<?php the_title(); ?>"  class="wp-post-image" />
```

### 🟠 XSS — `wp-tab-widget.php:396` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-tab-widget.php
+++ b/wp-tab-widget.php
@@ -396 +396 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <div class="entry-title"><a title="<?php the_title(); ?>" href="<?php the_permalink(); ?>"><?php echo $this->post_title( $title_length ); ?></a></div>
```

### 🟠 XSS — `wp-tab-widget.php:440` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-tab-widget.php
+++ b/wp-tab-widget.php
@@ -440 +440 @@
+// FIX: esc_html( $thumb_size )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wpt_thumbnail wpt_thumb_<?php echo $thumb_size; ?>">
```

### 🟠 XSS — `wp-tab-widget.php:445` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-tab-widget.php
+++ b/wp-tab-widget.php
@@ -445 +445 @@
+// FIX: esc_html( $thumb_size )   /* or esc_attr / wp_kses_post depending on context */
 <img src="<?php echo plugins_url( 'img/' . $thumb_size . 'thumb.png', __FILE__ ); ?>" alt="<?php the_title(); ?>"  class="wp-post-image" />
```

### 🟠 XSS — `wp-tab-widget.php:450` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-tab-widget.php
+++ b/wp-tab-widget.php
@@ -450 +450 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <div class="entry-title"><a title="<?php the_title(); ?>" href="<?php the_permalink(); ?>"><?php echo $this->post_title( $title_length ); ?></a></div>
```

### ⚪ RCE — `wp-tab-widget.php:242` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-tab-widget.php
+++ b/wp-tab-widget.php
@@ -242 +242 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 			extract( $args );
```

### ⚪ XSS — `wp-tab-widget.php:270` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-tab-widget.php
+++ b/wp-tab-widget.php
@@ -270 +270 @@
+							// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 							<li class="tab_title"><a href="#" id="<?php echo $tab; ?>-tab"><?php echo $label; ?></a></li>
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-tab-widget.php:615` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpt_view_count`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_wpt_view_count() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-tab-widget
Version:         1.2.11
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      <div class="wpt_thumbnail wpt_thumb_<?php echo $thumb_size; ?>">
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
