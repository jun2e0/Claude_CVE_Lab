# Vulnerability Scan Report — `lovedbyai-seo-for-llms-and-ai-search` v1.7.29

- Generated: 2026-09-18 00:27:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5e4947e2c9824f31513d433c697d0919046c4f6103df1ba7acb4f86432c6b63b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🧭 sweep_review | 4 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `lovedbyai-plugin.php:160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $token)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/lovedbyai-plugin.php
+++ b/lovedbyai-plugin.php
@@ -160 +160 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 delete_option($option_name); // Lazy delete expired token
```

### 🔵 OPTIONS_WRITE — `includes/manual-credentials-page.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/manual-credentials-page.php
+++ b/includes/manual-credentials-page.php
@@ -38 +38 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('geoguru_secret_token', sanitize_text_field(wp_unslash($_POST['geoguru_secret_token'])));
```

### 🧭 BROKEN_ACCESS_CONTROL — `lovedbyai-plugin.php:1112` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST geoguru/v1 /llm-source-event -> geoguru_rest_llm_source_event`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST geoguru/v1 /llm-source-event reaches geoguru_rest_llm_source_event() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\discovery-trigger-service.php:62` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST geoguru-api /trigger-discovery -> handle_trigger_request`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST geoguru-api /trigger-discovery reaches handle_trigger_request() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\indexnow-service.php:404` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST geoguru-api /indexnow-config -> rest_get_indexnow_config`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST geoguru-api /indexnow-config reaches rest_get_indexnow_config() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\settings-sync-service.php:45` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST geoguru-api /settings-sync -> handle_inbound_sync`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST geoguru-api /settings-sync reaches handle_inbound_sync() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          lovedbyai-seo-for-llms-and-ai-search
Version:         1.7.29
Finding:         options_write via delete_option
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      delete_option($option_name); // Lazy delete expired token
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
