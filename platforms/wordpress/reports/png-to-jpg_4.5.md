# Vulnerability Scan Report — `png-to-jpg` v4.5

- Generated: 2026-08-03 02:37:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eb15a01711a73577e59b972a27d1ad0b46c63617365fa708a503d9d00f44e226`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `png-to-jpg.php:396` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/png-to-jpg.php
+++ b/png-to-jpg.php
@@ -396 +396 @@
+						// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<a href="' . admin_url( sprintf( 'upload.php?%s', http_build_query( array_merge( $_GET, [ 'paged' => $i ] ) ) ) ) . '" class="button button-' . ( $i == $paged ? 'primary' : 'default' ) . '">' . $i . '</a>';
```

### 🟠 XSS — `png-to-jpg.php:410` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/png-to-jpg.php
+++ b/png-to-jpg.php
@@ -410 +410 @@
+					// FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
 					<th scope="col" id="filesize" class="manage-column column-filesize column-primary <?php echo empty( $_GET['order'] ) ? 'sortable' : ( $_GET['order'] == 'asc' ? 'sorted asc' : 'sorted desc' ) ?>" abbr="Filesize">
```

### 🟠 XSS — `png-to-jpg.php:411` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/png-to-jpg.php
+++ b/png-to-jpg.php
@@ -411 +411 @@
+						// FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="?page=<?php echo basename( __FILE__ ) ?>&amp;tab=convert&amp;order=<?php echo empty( $_GET['order'] ) || $_GET['order'] == 'asc' ? 'desc' : 'asc' ?>">
```

### 🟠 XSS — `png-to-jpg.php:471` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/png-to-jpg.php
+++ b/png-to-jpg.php
@@ -471 +471 @@
+						// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<a href="' . admin_url( sprintf( 'upload.php?%s', http_build_query( array_merge( $_GET, [ 'paged' => $i ] ) ) ) ) . '" class="button button-' . ( $i == $paged ? 'primary' : 'default' ) . '">' . $i . '</a>';
```

### 🟡 LFI — `png-to-jpg.php:804` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/png-to-jpg.php
+++ b/png-to-jpg.php
@@ -804 +804 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = fopen( $image, 'rb' );
```

### 🔵 XSS — `png-to-jpg.php:248` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/png-to-jpg.php
+++ b/png-to-jpg.php
@@ -248 +248 @@
+			// FIX: esc_html( $_POST['plugin_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php if( isset( $_POST['plugin_sent'] ) ) echo '<div class="updated"><p>' . __('Settings saved.') . '</p></div>'; ?>
```

### 🔵 XSS — `png-to-jpg.php:843` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/png-to-jpg.php
+++ b/png-to-jpg.php
@@ -843 +843 @@
+			// FIX: esc_html( $_POST['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 			if( ! wp_verify_nonce( $_POST['nonce'], 'convert_old_png' ) ) die ('Wrong nonce!');
```

### 🟣 BROKEN_ACCESS_CONTROL — `png-to-jpg.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hasTransparency`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hasTransparency() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          png-to-jpg
Version:         4.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      echo '<a href="' . admin_url( sprintf( 'upload.php?%s', http_build_query( array_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
