# Vulnerability Scan Report — `wc-abandoned-carts-by-small-fish-analytics` v2.6.4

- Generated: 2026-08-10 04:18:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `85117ff937ed672cb6e6493548a48f77bd8580a8cb0a95d64495e1a791979d9c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/class-sfa-wp-list-table.php:602` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-sfa-wp-list-table.php
+++ b/admin/class-sfa-wp-list-table.php
@@ -602 +602 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( "<option %s value='%s'>%s</option>\n",
```

### 🔵 XSS — `class-sfa-woocommerce-abandoned-carts.php:74` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-sfa-woocommerce-abandoned-carts.php
+++ b/class-sfa-woocommerce-abandoned-carts.php
@@ -74 +74 @@
+	    // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 	    <a href="?page=sfa-abandoned-carts&tab=sfa_dashboard" class="nav-tab <?php echo($tab == 'sfa_dashboard' ? 'nav-tab-active sfa-nav-tab-active' : ''); ?>">Dashboard</a>
```

### 🔵 XSS — `class-sfa-woocommerce-abandoned-carts.php:76` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-sfa-woocommerce-abandoned-carts.php
+++ b/class-sfa-woocommerce-abandoned-carts.php
@@ -76 +76 @@
+		// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="?page=sfa-abandoned-carts&tab=sfa_products" class="nav-tab <?php echo($tab == 'sfa_products' ? 'nav-tab-active sfa-nav-tab-active' : ''); ?>">Products</a>
```

### 🔵 XSS — `class-sfa-woocommerce-abandoned-carts.php:77` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-sfa-woocommerce-abandoned-carts.php
+++ b/class-sfa-woocommerce-abandoned-carts.php
@@ -77 +77 @@
+		// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="?page=sfa-abandoned-carts&tab=sfa_data" class="nav-tab <?php echo($tab == 'sfa_data' ? 'nav-tab-active sfa-nav-tab-active' : ''); ?>">Carts</a>
```

### 🔵 XSS — `class-sfa-woocommerce-abandoned-carts.php:78` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-sfa-woocommerce-abandoned-carts.php
+++ b/class-sfa-woocommerce-abandoned-carts.php
@@ -78 +78 @@
+		// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="?page=sfa-abandoned-carts&tab=sfa_help" class="nav-tab <?php echo($tab == 'sfa_help' ? 'nav-tab-active sfa-nav-tab-active' : ''); ?>">Help</a>
```

## Cross-verified false positives

### ⚫ XSS — `admin/class-sfa-wp-list-table.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-sfa-wp-list-table.php
+++ b/admin/class-sfa-wp-list-table.php
@@ -358 +358 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `admin/class-sfa-wp-list-table.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-sfa-wp-list-table.php
+++ b/admin/class-sfa-wp-list-table.php
@@ -360 +360 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `admin/class-sfa-wp-list-table.php:362` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-sfa-wp-list-table.php
+++ b/admin/class-sfa-wp-list-table.php
@@ -362 +362 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `admin/class-sfa-wp-list-table.php:364` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-sfa-wp-list-table.php
+++ b/admin/class-sfa-wp-list-table.php
@@ -364 +364 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          wc-abandoned-carts-by-small-fish-analytics
Version:         2.6.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 4
Root Cause:      printf( "<option %s value='%s'>%s</option>\n",
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
