# Vulnerability Scan Report — `stax-buddy-builder` v1.9.1

- Generated: 2026-08-27 06:24:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f41832b32631df6b0dfce36ea765e4acb1fd27bd06e5f4d397236d27d61fbbab`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `core/Notices.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bpb_admin_notice_viewed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax bpb_admin_notice_viewed() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/Notices.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/Plugin.php:740` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_bpb_installed_time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `core/Notices.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bpb_admin_notice_viewed is [NO-GUARD | HIGH] with guard=admin_post_bpb_admin_notice_viewed,wp_ajax_bpb_admin_notice_viewed and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/layout.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/layout.php
+++ b/admin/layout.php
@@ -23 +23 @@
+						// FIX: esc_html( $item['link'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo esc_url( $item['link'] ); ?>" class="ste-no-underline ste-text-white ste-font-medium ste-py-4 ste-px-6 ste-leading-normal focus:ste-shadow-none hover:ste-bg-blue-700 hover:ste-text-white <?php echo esc_attr( $active_class ); ?>">
```

---

```
======================================
Round Summary

Target:          stax-buddy-builder
Version:         1.9.1
Finding:         broken_access_control via authed-ajax:bpb_admin_notice_viewed
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_bpb_admin_notice_viewed -> bpb_admin_notice_viewed()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
