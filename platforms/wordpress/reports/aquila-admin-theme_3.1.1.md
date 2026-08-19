# Vulnerability Scan Report — `aquila-admin-theme` v3.1.1

- Generated: 2026-08-19 01:58:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bd029de755eca08b5f2b1e8ce281cd73dcd22deb88c98a9d216c526bfe2e3337`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/widgets/welcomeWidget.php:36` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/widgets/welcomeWidget.php
+++ b/admin/widgets/welcomeWidget.php
@@ -36 +36 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo "
```

### ⚪ XSS — `admin/options/createOptionsPage.php:11` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/options/createOptionsPage.php
+++ b/admin/options/createOptionsPage.php
@@ -11 +11 @@
+      // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
       <a href="?page=aquilaSettings&tab=generalSettings" class="nav-tab <?php echo $active_tab == 'generalSettings' ? 'nav-tab-active' : ''; ?>"><?php _e('General Settings', 'aquila-admin-theme'); ?></a>
```

### ⚪ XSS — `admin/options/createOptionsPage.php:12` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/options/createOptionsPage.php
+++ b/admin/options/createOptionsPage.php
@@ -12 +12 @@
+      // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
       <a href="?page=aquilaSettings&tab=logoSettings" class="nav-tab <?php echo $active_tab == 'logoSettings' ? 'nav-tab-active' : ''; ?>"><?php _e('Custom Logo', 'aquila-admin-theme'); ?></a>
```

### ⚪ XSS — `admin/options/createOptionsPage.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/options/createOptionsPage.php
+++ b/admin/options/createOptionsPage.php
@@ -13 +13 @@
+      // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
       <a href="?page=aquilaSettings&tab=colourSettings" class="nav-tab <?php echo $active_tab == 'colourSettings' ? 'nav-tab-active' : ''; ?>"><?php _e('Color Scheme', 'aquila-admin-theme'); ?></a>
```

### ⚪ XSS — `admin/options/createOptionsPage.php:14` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/options/createOptionsPage.php
+++ b/admin/options/createOptionsPage.php
@@ -14 +14 @@
+      // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
       <a href="?page=aquilaSettings&tab=help" class="nav-tab <?php echo $active_tab == 'help' ? 'nav-tab-active' : ''; ?>"><?php _e('Help', 'aquila-admin-theme'); ?></a>
```

---

```
======================================
Round Summary

Target:          aquila-admin-theme
Version:         3.1.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      echo "
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
