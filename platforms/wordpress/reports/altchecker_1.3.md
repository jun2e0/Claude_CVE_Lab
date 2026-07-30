# Vulnerability Scan Report — `altchecker` v1.3

- Generated: 2026-07-30 01:16:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `889c0b2c1409203c1e9df6a7276c2e01f8c1d19389db845858b07d8a878a7248`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `altchecker.php:73` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/altchecker.php
+++ b/altchecker.php
@@ -73 +73 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(__( 'Sending e-mail to %s  was succesfull!', 'altchecker' ),$user->display_name).'<br>';
```

### ⚪ XSS — `altchecker.php:135` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/altchecker.php
+++ b/altchecker.php
@@ -135 +135 @@
+          // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
           echo "<input type='hidden' name='pid".$id."' value='".$db."'>";
```

## Cross-verified false positives

### ⚫ XSS — `altchecker.php:145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/altchecker.php
+++ b/altchecker.php
@@ -145 +145 @@
+  // FIX: esc_html( $db )   /* or esc_attr / wp_kses_post depending on context */
   <Tr><td><a href="<?php the_permalink() ?>" target="_blank"><?php the_title(); $db++;?></a></td><td><<?php print $eredm[0]; ?></td></tr>
```

### ⚫ XSS — `altchecker.php:152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/altchecker.php
+++ b/altchecker.php
@@ -152 +152 @@
+       // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
        echo "<input type='hidden' name='pid".$id."' value='".$db."'>";
```

---

```
======================================
Round Summary

Target:          altchecker
Version:         1.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo sprintf(__( 'Sending e-mail to %s  was succesfull!', 'altchecker' ),$user->
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
