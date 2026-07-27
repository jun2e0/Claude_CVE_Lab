# Vulnerability Scan Report — `reorder-by-term` v1.3.1

- Generated: 2026-07-27 04:34:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8261696407afc2defb00492ee80ae3d50143734d78f7dcec3f077e9258ea99aa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `class-reorder-term-helper.php:427` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/class-reorder-term-helper.php
+++ b/class-reorder-term-helper.php
@@ -427 +427 @@
+				// FIX: esc_html( $tax_name )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<option value="%s" %s>%s</option>', esc_attr( $tax_name ), selected( $tax_name, $selected_tax, false ),  esc_html( $label ) );
```

### 🟡 XSS — `class-reorder-term-helper.php:454` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class-reorder-term-helper.php
+++ b/class-reorder-term-helper.php
@@ -454 +454 @@
+// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 printf( '<option value="%s" %s>%s</option>', esc_attr( $term->term_id ), selected( $selected_term, $term->term_id, false ),  esc_html( $label ) );
```

### 🔵 XSS — `class-reorder-term-builder.php:45` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-reorder-term-builder.php
+++ b/class-reorder-term-builder.php
@@ -45 +45 @@
+		// FIX: esc_html( $_POST[ 'nonce' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( !current_user_can( 'edit_pages' ) || !wp_verify_nonce( $_POST[ 'nonce' ], 'reorder-build-terms' ) ) die( '' );
```

### 🔵 XSS — `class-reorder-term-builder.php:78` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-reorder-term-builder.php
+++ b/class-reorder-term-builder.php
@@ -78 +78 @@
+		// FIX: esc_html( $_POST[ 'nonce' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( !current_user_can( 'edit_pages' ) || !wp_verify_nonce( $_POST[ 'nonce' ], 'reorder-build-terms' ) ) die( '' );
```

### 🔵 XSS — `class-reorder-term-helper.php:94` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-reorder-term-helper.php
+++ b/class-reorder-term-helper.php
@@ -94 +94 @@
+		// FIX: esc_html( $_POST['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( !wp_verify_nonce( $_POST['nonce'], 'sortnonce' ) ) die( '' );
```

### 🔵 XSS — `class-reorder-term-helper.php:198` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-reorder-term-helper.php
+++ b/class-reorder-term-helper.php
@@ -198 +198 @@
+		// FIX: esc_html( $_POST['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( !wp_verify_nonce( $_POST['nonce'], 'reorder-term-build' ) ) die( '' );
```

---

```
======================================
Round Summary

Target:          reorder-by-term
Version:         1.3.1
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      printf( '<option value="%s" %s>%s</option>', esc_attr( $tax_name ), selected( $t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
