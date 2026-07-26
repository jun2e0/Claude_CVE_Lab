# Vulnerability Scan Report — `flow-flow-social-streams` v5.0.5

- Generated: 2026-07-26 12:44:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4ed0bda8705c1f00d4721b4e7c0f4d0242a66d7d70dcaea44203159853ab1763`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `libs/flowflow/core/src/db/LADBManager.php:371` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/flowflow/core/src/db/LADBManager.php
+++ b/libs/flowflow/core/src/db/LADBManager.php
@@ -371 +371 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response->raw_body;
```

### 🟡 DESERIALIZE — `libs/flowflow/core/src/snapshots/LASnapshotManager.php:149` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/flowflow/core/src/snapshots/LASnapshotManager.php
+++ b/libs/flowflow/core/src/snapshots/LASnapshotManager.php
@@ -149 +149 @@
+// FIX: json_decode($all) OR unserialize($all, ['allowed_classes' => false])
 $all = unserialize($all);
```

### 🟡 SQLI — `libs/flowflow/core/src/snapshots/LASnapshotManager.php:191` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libs/flowflow/core/src/snapshots/LASnapshotManager.php
+++ b/libs/flowflow/core/src/snapshots/LASnapshotManager.php
@@ -191 +191 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $op )   /* never interpolate raw */
 $op = $dbm->conn()->query ('DELETE FROM ?n WHERE `id`=?s', $dbm->snapshot_table_name, $_REQUEST['id']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/FFEngagementTracker.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ff_track_engagement`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handleRequest() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ff_engagement'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/FFEngagementTracker.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ff_track_engagement`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handleRequest() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/FFEngagementTracker.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/FFEngagementTracker.php
+++ b/includes/FFEngagementTracker.php
@@ -53 +53 @@
+        // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
         $raw = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          flow-flow-social-streams
Version:         5.0.5
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      echo $response->raw_body;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
