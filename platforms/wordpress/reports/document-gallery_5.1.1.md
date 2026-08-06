# Vulnerability Scan Report — `document-gallery` v5.1.1

- Generated: 2026-08-06 01:20:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1ed2f65cac52ad602f2aa7c18b1d0ebf2236499ec3452e2508e3570f808fb04a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🔶 axis_review | 4 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/admin/class-ajax-handler.php:50` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/admin/class-ajax-handler.php
+++ b/src/admin/class-ajax-handler.php
@@ -50 +50 @@
+			// FIX: esc_html( $_REQUEST['atts'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo DocumentGallery::doShortcode( $_REQUEST['atts'] );
```

### 🟠 RCE — `src/inc/thumbers/class-ghostscript-thumber.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/src/inc/thumbers/class-ghostscript-thumber.php
+++ b/src/inc/thumbers/class-ghostscript-thumber.php
@@ -99 +99 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $executable ) + allowlist
 				$executable = exec( 'where gswin*c.exe' );
```

### 🟠 RCE — `src/inc/thumbers/class-ghostscript-thumber.php:106` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/src/inc/thumbers/class-ghostscript-thumber.php
+++ b/src/inc/thumbers/class-ghostscript-thumber.php
@@ -106 +106 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $executable ) + allowlist
 				$executable = exec( 'dir /o:n/s/b "C:\Program Files\gs\*gswin*c.exe"' );
```

### 🟠 RCE — `src/inc/thumbers/class-ghostscript-thumber.php:112` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/src/inc/thumbers/class-ghostscript-thumber.php
+++ b/src/inc/thumbers/class-ghostscript-thumber.php
@@ -112 +112 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $executable ) + allowlist
 				$executable = exec( 'dir /o:n/s/b "C:\Program Files (x86)\gs\*gswin32c.exe"' );
```

### 🟠 RCE — `src/inc/thumbers/class-ghostscript-thumber.php:119` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `exec`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches exec with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches exec

**Suggested fix (diff):**

```diff
--- a/src/inc/thumbers/class-ghostscript-thumber.php
+++ b/src/inc/thumbers/class-ghostscript-thumber.php
@@ -119 +119 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $executable ) + allowlist
 			$executable = exec( 'which gs' );
```

### ⚪ XSS — `src/admin/class-admin.php:55` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/admin/class-admin.php
+++ b/src/admin/class-admin.php
@@ -55 +55 @@
+			// FIX: esc_html( $current )   /* or esc_attr / wp_kses_post depending on context */
 			<form method="post" action="options.php?tab=<?php echo self::$current; ?>" id="<?php echo self::$current ?>">
```

### ⚪ LFI — `src/admin/class-admin.php:279` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/admin/class-admin.php
+++ b/src/admin/class-admin.php
@@ -279 +279 @@
+		// FIX: use an allowlist; validate_file($current) and restrict to a known base dir
 		include_once DG_PATH . 'admin/tabs/' . self::$current . '.php';
```

### ⚪ LFI — `src/admin/class-admin.php:304` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/admin/class-admin.php
+++ b/src/admin/class-admin.php
@@ -304 +304 @@
+			// FIX: use an allowlist; validate_file($current) and restrict to a known base dir
 			include_once DG_PATH . 'admin/tabs/' . self::$current . '.php';
```

### 🔶 XSS — `src/admin/class-ajax-handler.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `src/inc/thumbers/thumber-co/class-thumber-client.php:99` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in receiveThumbResponse (reach=AJAX-NOPRIV) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/admin/class-ajax-handler.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler generateIcons is [NO-GUARD | HIGH] with guard=wp_ajax_dg_generate_icons,wp_ajax_nopriv_dg_generate_icons and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/inc/thumbers/thumber-co/class-thumber-client.php:99` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler receiveThumbResponse is [NO-GUARD | HIGH] with guard=admin_post_nopriv_ and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `src/inc/thumbers/thumber-co/thumber-client/client.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/src/inc/thumbers/thumber-co/thumber-client/client.php
+++ b/src/inc/thumbers/thumber-co/thumber-client/client.php
@@ -120 +120 @@
+      // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
       $json = stream_get_contents(fopen('php://input', 'r'));
```

---

```
======================================
Round Summary

Target:          document-gallery
Version:         5.1.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 1
Root Cause:      echo DocumentGallery::doShortcode( $_REQUEST['atts'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
