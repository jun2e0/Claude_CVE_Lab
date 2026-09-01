# Vulnerability Scan Report — `co-marquage-service-public` v0.5.77

- Generated: 2026-09-01 23:26:23Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9f30ea64badc2e32d09d5fef3948b80898a1ee915b85b1ad3ce9b730988c909f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/front/loader.class.php:24` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/front/loader.class.php
+++ b/includes/front/loader.class.php
@@ -24 +24 @@
+		// FIX: esc_html( $_GET['xml'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( !empty($_GET['xml']) ) echo '<meta name="robots" content="noindex,follow" />';
```

### 🟡 XSS — `includes/admin/requires.class.php:96` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/requires.class.php
+++ b/includes/admin/requires.class.php
@@ -96 +96 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🔶 XSS — `includes/front/loader.class.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `templates/models/_header.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/models/_header.php
+++ b/templates/models/_header.php
@@ -9 +9 @@
+        // FIX: esc_html( $_POST['co-search'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="search" name="co-search"  id="co-searchinput" title="recherche" placeholder="ex. : Passeport, acte de naissance, ..." value="<?php echo esc_html((isset($_POST['co-search']))? htmlentities($_POST['co-search']) : null) ?>">
```

---

```
======================================
Round Summary

Target:          co-marquage-service-public
Version:         0.5.77
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      if( !empty($_GET['xml']) ) echo '<meta name="robots" content="noindex,follow" />
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
