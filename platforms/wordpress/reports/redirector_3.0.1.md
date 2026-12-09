# Vulnerability Scan Report — `redirector` v3.0.1

- Generated: 2026-12-09 10:43:14Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2249dcc6e0b5cf81cd055f13d554b4ac7fd07bf3f67275593301f98574da3672`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `classes/class.redirector.php:134` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/class.redirector.php
+++ b/classes/class.redirector.php
@@ -134 +134 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 		wp_redirect( apply_filters( 'redirector-redirect-url', $redirect_url, $redirect, $post ), apply_filters( 'redirector-status-code', 301 ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class.redirector.admin.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:redirector-search-posts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax search_posts() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `classes/class.redirector.admin.php:601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class.redirector.admin.php
+++ b/classes/class.redirector.admin.php
@@ -601 +601 @@
+		// FIX: esc_html( $_REQUEST['search'] )   /* or esc_attr / wp_kses_post depending on context */
 		printf( '<h2>' . __( 'Search Result for „%s“', 'redirector' ) . '</h2>', sanitize_text_field( $_REQUEST['search'] ) );
```

---

```
======================================
Round Summary

Target:          redirector
Version:         3.0.1
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      wp_redirect( apply_filters( 'redirector-redirect-url', $redirect_url, $redirect,
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
