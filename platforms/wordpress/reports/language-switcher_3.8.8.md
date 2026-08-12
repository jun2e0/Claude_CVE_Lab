# Vulnerability Scan Report — `language-switcher` v3.8.8

- Generated: 2026-08-12 08:36:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a786aebeb2cb25aa7061ef117df971e5dff9fbb6b1e71fb0d952af01de6c4311`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 6 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-language-switcher-settings.php:581` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-language-switcher-settings.php
+++ b/includes/class-language-switcher-settings.php
@@ -581 +581 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_kses_normalize_entities($html);
```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-language-switcher.php:402` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=language_switcher, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-language-switcher.php:404` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=main_language, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-language-switcher.php:1471` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=main_language, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-language-switcher.php:1492` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=main_language, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-language-switcher.php:1496` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=language_switcher, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/lib/class-language-switcher-admin-api.php:607` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          language-switcher
Version:         3.8.8
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      echo wp_kses_normalize_entities($html);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
