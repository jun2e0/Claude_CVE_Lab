# Vulnerability Scan Report — `yet-another-related-posts-plugin` v5.30.11

- Generated: 2026-07-29 09:43:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3dbcf0a1ff08e294dfac56ba039da97efe3bba9fa4f2e35f7fb20e8d41fa2270`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `classes/YARPP_Admin.php:757` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/YARPP_Admin.php
+++ b/classes/YARPP_Admin.php
@@ -757 +757 @@
+// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 echo "<span><input type='checkbox' name='exclude[{$term->term_taxonomy_id}]' id='exclude_{$term->term_taxonomy_id}' value='true' /> <label for='exclude_{$term->term_taxonomy_id}'>" . esc_html( $term->name ) . '</label></span> ';
```

### 🟡 XSS — `classes/YARPP_Admin.php:793` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/YARPP_Admin.php
+++ b/classes/YARPP_Admin.php
@@ -793 +793 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo $return;
```

### ⚪ SQLI — `classes/YARPP_Admin.php:768` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/YARPP_Admin.php
+++ b/classes/YARPP_Admin.php
@@ -768 +768 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		return $wpdb->get_col( "select term_id from $wpdb->term_taxonomy where taxonomy = '{$taxonomy}' and term_taxonomy_id in (" . join( ',', $tt_ids ) . ')' );
```

---

```
======================================
Round Summary

Target:          yet-another-related-posts-plugin
Version:         5.30.11
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo "<span><input type='checkbox' name='exclude[{$term->term_taxonomy_id}]' id=
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
