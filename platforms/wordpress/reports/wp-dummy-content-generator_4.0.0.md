# Vulnerability Scan Report — `wp-dummy-content-generator` v4.0.0

- Generated: 2026-09-08 22:34:40Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `178b5caf976ba6e19763ec51747a4c3a490bb78a05311d3be7313e8ebea95f3a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 6 |
| ⚪ needs_review | 6 |

> Knowledge base has 6 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### ⚪ XSS — `admin/template/wp_dummy_content_generator-posts.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/template/wp_dummy_content_generator-posts.php
+++ b/admin/template/wp_dummy_content_generator-posts.php
@@ -19 +19 @@
+		    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		    <a href="?page=wp_dummy_content_generator-posts&tab=generate_posts" class="nav-tab <?php echo $active_tab == 'generate_posts' ? 'nav-tab-active' : ''; ?>">Generate Posts</a>
```

### ⚪ XSS — `admin/template/wp_dummy_content_generator-posts.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/template/wp_dummy_content_generator-posts.php
+++ b/admin/template/wp_dummy_content_generator-posts.php
@@ -20 +20 @@
+		    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		    <a href="?page=wp_dummy_content_generator-posts&tab=view_posts" class="nav-tab <?php echo $active_tab == 'view_posts' ? 'nav-tab-active' : ''; ?>">View Fake Posts</a>
```

### ⚪ XSS — `admin/template/wp_dummy_content_generator-products.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/template/wp_dummy_content_generator-products.php
+++ b/admin/template/wp_dummy_content_generator-products.php
@@ -22 +22 @@
+		    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		    <a href="?page=wp_dummy_content_generator-products&tab=generate_products" class="nav-tab <?php echo $active_tab == 'generate_products' ? 'nav-tab-active' : ''; ?>">Generate Products</a>
```

### ⚪ XSS — `admin/template/wp_dummy_content_generator-products.php:23` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/template/wp_dummy_content_generator-products.php
+++ b/admin/template/wp_dummy_content_generator-products.php
@@ -23 +23 @@
+		    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		    <a href="?page=wp_dummy_content_generator-products&tab=view_products" class="nav-tab <?php echo $active_tab == 'view_products' ? 'nav-tab-active' : ''; ?>">View Fake Products</a>
```

### ⚪ XSS — `admin/template/wp_dummy_content_generator-users.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/template/wp_dummy_content_generator-users.php
+++ b/admin/template/wp_dummy_content_generator-users.php
@@ -19 +19 @@
+		    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		    <a href="?page=wp_dummy_content_generator-users&tab=generate_users" class="nav-tab <?php echo $active_tab == 'generate_users' ? 'nav-tab-active' : ''; ?>">Generate Users</a>
```

### ⚪ XSS — `admin/template/wp_dummy_content_generator-users.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/template/wp_dummy_content_generator-users.php
+++ b/admin/template/wp_dummy_content_generator-users.php
@@ -20 +20 @@
+		    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 		    <a href="?page=wp_dummy_content_generator-users&tab=view_users" class="nav-tab <?php echo $active_tab == 'view_users' ? 'nav-tab-active' : ''; ?>">View Fake Users</a>
```

### 🔶 XSS — `admin/template/wp_dummy_content_generator-posts.php:19` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/template/wp_dummy_content_generator-posts.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/template/wp_dummy_content_generator-products.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/template/wp_dummy_content_generator-products.php:23` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/template/wp_dummy_content_generator-users.php:19` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/template/wp_dummy_content_generator-users.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-dummy-content-generator
Version:         4.0.0
Finding:         xss via echo
Status:          needs_review
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      <a href="?page=wp_dummy_content_generator-posts&tab=generate_posts" class="nav-t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
