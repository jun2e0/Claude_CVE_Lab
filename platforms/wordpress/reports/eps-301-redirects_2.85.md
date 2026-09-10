# Vulnerability Scan Report — `eps-301-redirects` v2.85

- Generated: 2026-09-10 04:46:08Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e1fc1601bc35a9b7c20330363cf7fe540a3ea7a1d16010b8ac5d2c9c6dbef83a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 CONTENT_DELETE — `eps-301-redirects.php:870` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wpdb_delete, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/eps-301-redirects.php
+++ b/eps-301-redirects.php
@@ -870 +870 @@
+      // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
       $results = $wpdb->delete($table_name, array('ID' => intval($_POST['id']))); //phpcs:ignore
```

## Cross-verified false positives

### ⚫ XSS — `eps-301-redirects.php:865` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/eps-301-redirects.php
+++ b/eps-301-redirects.php
@@ -865 +865 @@
+      // FIX: esc_html( $_POST['id'] )   /* or esc_attr / wp_kses_post depending on context */
       if (!isset($_POST['id'])) exit();
```

### ⚫ XSS — `eps-301-redirects.php:871` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/eps-301-redirects.php
+++ b/eps-301-redirects.php
@@ -871 +871 @@
+      // FIX: esc_html( $_POST['id'] )   /* or esc_attr / wp_kses_post depending on context */
       echo json_encode(array('id' => intval($_POST['id'])));
```

### ⚫ BROKEN_ACCESS_CONTROL — `eps-301-redirects.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:eps_dismiss_pointer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax dismiss_pointer_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          eps-301-redirects
Version:         2.85
Finding:         content_delete via wpdb_delete
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      $results = $wpdb->delete($table_name, array('ID' => intval($_POST['id']))); //ph
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
