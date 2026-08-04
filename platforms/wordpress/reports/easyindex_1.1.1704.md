# Vulnerability Scan Report — `easyindex` v1.1.1704

- Generated: 2026-08-04 12:56:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `39357985718bd8bfc8ad99ab576db45fdd570c578271c44df63af44e7efbcc28`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 4 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `lib/EasyIndexGenerateThumbs.php:526` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/EasyIndexGenerateThumbs.php
+++ b/lib/EasyIndexGenerateThumbs.php
@@ -526 +526 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 wp_remote_post($url, $requestArgs);
```

### ⚪ XSS — `lib/EasyIndexIndexEdit.php:435` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/EasyIndexIndexEdit.php
+++ b/lib/EasyIndexIndexEdit.php
@@ -435 +435 @@
+        // FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
         echo $template->replace($data, EasyIndexTemplate::PRESERVEWHITESPACE | EasyIndexTemplate::PRESERVECOMMENTS);
```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/EasyIndex.php:208` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:easyindexMore`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'easyindexMore' -> getMore() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/EasyIndex.php:290` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyindexSaveImage`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax saveImage() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lib/EasyIndexSettings.php:186` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=EasyIndex, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lib/EasyIndexThumbnail.php:362` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=easyindexSourceUrl, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `lib/EasyIndexSettings.php:605` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler updateTermThumb is [NO-GUARD | HIGH] with guard=wp_ajax_easyindexTermThumb and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `lib/EasyIndex.php:887` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler generateThumbs is [NO-GUARD | HIGH] with guard=wp_ajax_easyindexGenerateThumbs and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          easyindex
Version:         1.1.1704
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      wp_remote_post($url, $requestArgs);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
