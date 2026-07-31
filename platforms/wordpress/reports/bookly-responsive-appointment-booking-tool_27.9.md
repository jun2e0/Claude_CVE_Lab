# Vulnerability Scan Report — `bookly-responsive-appointment-booking-tool` v27.9

- Generated: 2026-07-31 02:13:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a8a978692b8684a2654e6774b126bd5ddf798830b713f9e341978463753fa08f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 7 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ OPTIONS_WRITE — `lib/Plugin.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/Plugin.php
+++ b/lib/Plugin.php
@@ -150 +150 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'bookly_admin_preferred_language', $locale );
```

### ⚫ LFI — `lib/base/Request.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/base/Request.php
+++ b/lib/base/Request.php
@@ -34 +34 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             parent::__construct( json_decode( file_get_contents( 'php://input' ), true ) ?: array() );
```

### ⚫ LFI — `lib/base/Request.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/base/Request.php
+++ b/lib/base/Request.php
@@ -40 +40 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             $input = file_get_contents( 'php://input' );
```

### ⚫ OPEN_REDIRECT — `lib/utils/Common.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [interprocedural (param $url)]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/lib/utils/Common.php
+++ b/lib/utils/Common.php
@@ -87 +87 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
         header( 'Location: ' . $url, true, 302 );
```

### ⚫ HEADER_INJECTION — `lib/utils/Common.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [interprocedural (param $url)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lib/utils/Common.php
+++ b/lib/utils/Common.php
@@ -87 +87 @@
+        // FIX: strip CR/LF and sanitize before header( $url )
         header( 'Location: ' . $url, true, 302 );
```

### ⚫ OPTIONS_WRITE — `lib/PluginsUpdater.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/PluginsUpdater.php
+++ b/lib/PluginsUpdater.php
@@ -240 +240 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'external_updates-' . $slug, $plugin_checked );
```

### ⚫ XSS — `backend/components/support/templates/_email_to_support.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/backend/components/support/templates/_email_to_support.php
+++ b/backend/components/support/templates/_email_to_support.php
@@ -20 +20 @@
+// FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo esc_html( $_SERVER['HTTP_REFERER'] ) ?></p>
```

---

```
======================================
Round Summary

Target:          bookly-responsive-appointment-booking-tool
Version:         27.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 7
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
