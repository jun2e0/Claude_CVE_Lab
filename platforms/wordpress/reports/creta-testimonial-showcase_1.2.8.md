# Vulnerability Scan Report — `creta-testimonial-showcase` v1.2.8

- Generated: 2026-08-11 08:33:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1e83c75839e2be1ee2e2f71a4ae1997e34bcf8505aa11f14d6442c774dbd5cf1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/class-meta-shortcode.php:315` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-meta-shortcode.php
+++ b/admin/class-meta-shortcode.php
@@ -315 +315 @@
+// FIX: esc_html( $font )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="cretats-testimonial-shortcode"' . cretats_get_inline_style(['font_family' => $font,'color' => $color, 'bg_color' => $bg_color, 'block_bg_color' => $block_bg_color]) . '>';
```

### 🟡 LFI — `admin/class-meta-shortcode.php:318` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-meta-shortcode.php
+++ b/admin/class-meta-shortcode.php
@@ -318 +318 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 include $path;
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-meta-shortcode.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cretats_get_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax cretats_get_notice_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/layout-7.php:42` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_cretats_sc_bg_color)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `admin/themes-page/themes-page.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/themes-page/themes-page.php
+++ b/admin/themes-page/themes-page.php
@@ -37 +37 @@
+    // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
     $body = json_decode( file_get_contents( 'php://input' ), true );
```

---

```
======================================
Round Summary

Target:          creta-testimonial-showcase
Version:         1.2.8
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      echo '<div class="cretats-testimonial-shortcode"' . cretats_get_inline_style(['f
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
