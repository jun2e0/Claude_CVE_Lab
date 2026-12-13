# Vulnerability Scan Report — `query-filter` v0.0.2

- Generated: 2026-12-13 00:52:15Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `08342a0c076cc856d0bcd39292bbc05df6b23f36ed3215c8b48d9f79404923d9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/JQueryFilterWidget.php:139` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/JQueryFilterWidget.php
+++ b/inc/JQueryFilterWidget.php
@@ -139 +139 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf('<input id="filtr-%s-%s-%s" class="inc" type="checkbox" value="%s" name="%s[]" %s />',
```

### 🟡 XSS — `trunk/inc/JQueryFilterWidget.php:139` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/trunk/inc/JQueryFilterWidget.php
+++ b/trunk/inc/JQueryFilterWidget.php
@@ -139 +139 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf('<input id="filtr-%s-%s-%s" class="inc" type="checkbox" value="%s" name="%s[]" %s />',
```

### 🟣 BROKEN_ACCESS_CONTROL — `j-query-filter.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sidebar_query_filter`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler j_query_filter() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `trunk/j-query-filter.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sidebar_query_filter`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler j_query_filter() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          query-filter
Version:         0.0.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      printf('<input id="filtr-%s-%s-%s" class="inc" type="checkbox" value="%s" name="
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
