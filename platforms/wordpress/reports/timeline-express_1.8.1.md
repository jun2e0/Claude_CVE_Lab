# Vulnerability Scan Report — `timeline-express` v1.8.1

- Generated: 2026-08-06 09:03:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9b61e37eb032861041fd74b60ad1f4dcdc32ae55d84c89334fed1c4dbfe2ffff`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `lib/classes/class-timeline-express-admin.php:78` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:timeline_express_toggle_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax toggle_cache() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lib/classes/class-timeline-express-initialize.php:131` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=timeline-express-query-, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `lib/classes/class-timeline-express-2-week-notice.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/lib/classes/class-timeline-express-2-week-notice.php
+++ b/lib/classes/class-timeline-express-2-week-notice.php
@@ -87 +87 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		wp_redirect( $_SERVER['HTTP_REFERER'], '200' );
```

### ⚫ OPEN_REDIRECT — `lib/classes/usage-tracking/class-wp-plugin-usage-tracker.php:340` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/lib/classes/usage-tracking/class-wp-plugin-usage-tracker.php
+++ b/lib/classes/usage-tracking/class-wp-plugin-usage-tracker.php
@@ -340 +340 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		wp_redirect( $_SERVER['HTTP_REFERER'], '200' );
```

### ⚫ OPEN_REDIRECT — `lib/classes/usage-tracking/class-wp-plugin-usage-tracker.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/classes/usage-tracking/class-wp-plugin-usage-tracker.php
+++ b/lib/classes/usage-tracking/class-wp-plugin-usage-tracker.php
@@ -209 +209 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect( $_SERVER['HTTP_REFERER'], '200' );
```

### ⚫ XSS — `lib/admin/pages/page.welcome.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/admin/pages/page.welcome.php
+++ b/lib/admin/pages/page.welcome.php
@@ -46 +46 @@
+		// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="nav-tab <?php echo 'timeline-express-getting-started' === $selected ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url(
```

### ⚫ XSS — `lib/admin/pages/page.welcome.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/admin/pages/page.welcome.php
+++ b/lib/admin/pages/page.welcome.php
@@ -58 +58 @@
+		// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="nav-tab <?php echo 'timeline-express-author' === $selected ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url(
```

### ⚫ PHP_OBJECT_INJECTION — `lib/admin/CMB2/includes/types/CMB2_Type_Taxonomy_Base.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('cmb2'), not plugin-authored attack surface. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          timeline-express
Version:         1.8.1
Finding:         broken_access_control via authed-ajax:timeline_express_toggle_cache
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 6
Root Cause:      wp_ajax_timeline_express_toggle_cache -> toggle_cache()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
