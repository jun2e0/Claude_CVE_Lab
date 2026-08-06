# Vulnerability Scan Report — `arconix-faq` v1.9.7

- Generated: 2026-08-06 00:30:07Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `3136281b5cedd044b9d2b6e3356da55087d5f51b0296e2ea2d10b14f00c1cdfe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 HEADER_INJECTION — `includes/component/tracking-data/ts-tracking.php:322` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/component/tracking-data/ts-tracking.php
+++ b/includes/component/tracking-data/ts-tracking.php
@@ -322 +322 @@
+			// FIX: strip CR/LF and sanitize before header( $_SERVER[ 'HTTP_REFERER' ] )
 			@header( 'Location: ' . $_SERVER[ 'HTTP_REFERER' ] );
```

### 🔵 HEADER_INJECTION — `includes/component/tracking-data/ts-tracking.php:326` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/component/tracking-data/ts-tracking.php
+++ b/includes/component/tracking-data/ts-tracking.php
@@ -326 +326 @@
+			// FIX: strip CR/LF and sanitize before header( $_SERVER[ 'HTTP_REFERER' ] )
 			@header( 'Location: ' . $_SERVER[ 'HTTP_REFERER' ] );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/component/welcome-page/ts-welcome.php:125` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=active_TS_plugins, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/metabox/helpers/cmb_Meta_Box_types.php:83` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/metabox/includes/types/CMB2_Type_Taxonomy_Base.php:80` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/component/tracking-data/ts-tracking.php:322` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/component/tracking-data/ts-tracking.php
+++ b/includes/component/tracking-data/ts-tracking.php
@@ -322 +322 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER[ 'HTTP_REFERER' ], home_url() ) )
 			@header( 'Location: ' . $_SERVER[ 'HTTP_REFERER' ] );
```

### ⚫ OPEN_REDIRECT — `includes/component/tracking-data/ts-tracking.php:326` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/component/tracking-data/ts-tracking.php
+++ b/includes/component/tracking-data/ts-tracking.php
@@ -326 +326 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER[ 'HTTP_REFERER' ], home_url() ) )
 			@header( 'Location: ' . $_SERVER[ 'HTTP_REFERER' ] );
```

---

```
======================================
Round Summary

Target:          arconix-faq
Version:         1.9.7
Finding:         header_injection via header
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      @header( 'Location: ' . $_SERVER[ 'HTTP_REFERER' ] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
