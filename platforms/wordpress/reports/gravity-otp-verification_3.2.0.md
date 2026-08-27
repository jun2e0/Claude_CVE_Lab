# Vulnerability Scan Report — `gravity-otp-verification` v3.2.0

- Generated: 2026-08-27 00:22:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `59b91330c0a3d130d488557832c07ecf8bd8dc7adcaa7f525a5a9825c52123f1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟣 authz_review | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 CONTENT_DELETE — `gravity-otp-verification.php:1674` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wpdb_delete, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/gravity-otp-verification.php
+++ b/gravity-otp-verification.php
@@ -1674 +1674 @@
+              // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
               $del4db = $wpdb->delete($table, array('ID' => sanitize_text_field(wp_unslash($_POST["dparam"]))), array('%d'));
```

### 🟣 BROKEN_ACCESS_CONTROL — `gravity-otp-verification.php:710` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:send_otp`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler send_otp_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['gravity_otp_verification_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `gravity-otp-verification.php:707` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gravity-otp-verification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handel_ajax_req() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `gravity-otp-verification.php:709` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:send_otp`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax send_otp_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `gravity-otp-verification.php:1692` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $res reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `gravity-otp-verification.php:1236` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $res_obj reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `gravity-otp-verification.php:95` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler send_otp_callback is [PUBLIC | HIGH] with guard=gravity_otp_verification_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `gravity-otp-verification.php:1692` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/gravity-otp-verification.php
+++ b/gravity-otp-verification.php
@@ -1692 +1692 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 $res = $wpdb->query("DELETE FROM $table WHERE ID IN($ids)");
```

### ⚫ SQLI — `gravity-otp-verification.php:1712` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/gravity-otp-verification.php
+++ b/gravity-otp-verification.php
@@ -1712 +1712 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $del )   /* never interpolate raw */
 $del = $wpdb->query("TRUNCATE TABLE `$table`");
```

### ⚫ SQLI — `gravity-otp-verification.php:1236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/gravity-otp-verification.php
+++ b/gravity-otp-verification.php
@@ -1236 +1236 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $res_obj )   /* never interpolate raw */
 $res_obj = $wpdb->get_results($query);
```

---

```
======================================
Round Summary

Target:          gravity-otp-verification
Version:         3.2.0
Finding:         content_delete via wpdb_delete
Status:          inconclusive_authgated
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      $del4db = $wpdb->delete($table, array('ID' => sanitize_text_field(wp_unslash($_P
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
