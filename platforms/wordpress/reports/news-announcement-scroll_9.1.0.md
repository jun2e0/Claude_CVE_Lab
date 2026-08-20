# Vulnerability Scan Report — `news-announcement-scroll` v9.1.0

- Generated: 2026-08-20 12:21:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d0dba48e89448cda918a34cca6023ad171576d09d00b9d726e527af17eb88a77`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `pages/content-management-edit.php:127` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-edit.php
+++ b/pages/content-management-edit.php
@@ -127 +127 @@
+// FIX: esc_html( $form['gNews_order'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="gNews_order" type="text" id="gNews_order" value="<?php echo $form['gNews_order']; ?>" maxlength="2" />
```

### 🟡 XSS — `pages/content-management-edit.php:148` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-edit.php
+++ b/pages/content-management-edit.php
@@ -148 +148 @@
+// FIX: esc_html( $form['gnews_redirect_link'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="gnews_redirect_link" type="text" id="gnews_redirect_link" style='width:25%' value="<?php echo $form['gnews_redirect_link']; ?>" />
```

### 🟡 XSS — `pages/content-management-edit.php:184` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-edit.php
+++ b/pages/content-management-edit.php
@@ -184 +184 @@
+// FIX: esc_html( $form['gNews_date'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="gNews_date" type="text" id="gNews_date" value="<?php echo substr( $form['gNews_date'], 0, 10 ); ?>" maxlength="10" />
```

### 🟡 XSS — `pages/content-management-edit.php:188` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pages/content-management-edit.php
+++ b/pages/content-management-edit.php
@@ -188 +188 @@
+// FIX: esc_html( $form['gNews_expiration'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="gNews_expiration" type="text" id="gNews_expiration" value="<?php echo substr( $form['gNews_expiration'], 0, 10 ); ?>" maxlength="10" />
```

### 🔶 XSS — `news-announcement-scroll.php:309` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=gNewsAnnouncementnoannouncement)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          news-announcement-scroll
Version:         9.1.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      <input name="gNews_order" type="text" id="gNews_order" value="<?php echo $form['
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
