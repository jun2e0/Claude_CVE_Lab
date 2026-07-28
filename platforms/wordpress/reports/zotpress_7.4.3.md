# Vulnerability Scan Report — `zotpress` v7.4.3

- Generated: 2026-07-28 05:22:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4de9c80c23df0367e2152b36a82ace9e91375c61531a3fa49f9e57891d24dcea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `lib/shortcode/shortcode.class.lib.php:213` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/shortcode/shortcode.class.lib.php
+++ b/lib/shortcode/shortcode.class.lib.php
@@ -213 +213 @@
+				// FIX: use an allowlist; validate_file($_GET['page']) and restrict to a known base dir
 				&& $_GET['page'] == "Zotpress" // REVIEW: only include GET if admin?
```

### 🟠 LFI — `lib/shortcode/shortcode.class.lib.php:239` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/shortcode/shortcode.class.lib.php
+++ b/lib/shortcode/shortcode.class.lib.php
@@ -239 +239 @@
+				// FIX: use an allowlist; validate_file($_GET['page']) and restrict to a known base dir
 				&& $_GET['page'] == "Zotpress" // REVIEW: only include GET if admin?
```

### 🟠 LFI — `lib/shortcode/shortcode.class.lib.php:246` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/shortcode/shortcode.class.lib.php
+++ b/lib/shortcode/shortcode.class.lib.php
@@ -246 +246 @@
+				// FIX: use an allowlist; validate_file($_GET['page']) and restrict to a known base dir
 				&& $_GET['page'] == "Zotpress" // REVIEW: only include GET if admin?
```

### 🟠 LFI — `lib/shortcode/shortcode.class.lib.php:279` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/shortcode/shortcode.class.lib.php
+++ b/lib/shortcode/shortcode.class.lib.php
@@ -279 +279 @@
+				// FIX: use an allowlist; validate_file($_GET['page']) and restrict to a known base dir
 				&& $_GET['page'] == "Zotpress" // REVIEW: only include GET if admin?
```

### 🟣 BROKEN_ACCESS_CONTROL — `zotpress.php:545` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:zpNoticesViaAJAX`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax Zotpress_dismiss_update_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `lib/admin/admin.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/admin/admin.php
+++ b/lib/admin/admin.php
@@ -141 +141 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query(
```

---

```
======================================
Round Summary

Target:          zotpress
Version:         7.4.3
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      && $_GET['page'] == "Zotpress" // REVIEW: only include GET if admin?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
