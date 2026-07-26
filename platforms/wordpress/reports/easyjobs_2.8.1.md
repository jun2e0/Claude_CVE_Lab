# Vulnerability Scan Report — `easyjobs` v2.8.1

- Generated: 2026-07-26 15:01:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `56ede5aa2726d8ea9c272d7566aed4a51f22f307295e34577d8bb4fce47d917c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 79 |
| ⚫ likely_false_positive | 36 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `admin/includes/class-easyjobs-admin-candidates.php:110` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-candidates.php
+++ b/admin/includes/class-easyjobs-admin-candidates.php
@@ -110 +110 @@
+        // FIX: strip CR/LF and sanitize before header( $disposition )
         header( 'Content-Disposition: ' . $disposition . '; filename="resume.pdf"' );
```

### 🟠 HEADER_INJECTION — `admin/includes/class-easyjobs-admin-candidates.php:826` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-candidates.php
+++ b/admin/includes/class-easyjobs-admin-candidates.php
@@ -826 +826 @@
+		// FIX: strip CR/LF and sanitize before header( $disposition )
 		header( 'Content-Disposition: ' . $disposition . '; filename="' . $filename . '"' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:139` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_connect_api`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax connect_api() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:140` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_disconnect_api`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax disconnect_api() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:141` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_signin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sign_in() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:142` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_company`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_company() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:143` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_signup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sign_up() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:144` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_create_company`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax create_company() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:145` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:146` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_states`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_states() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:147` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_cities`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_cities() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:148` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_verification_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_verification_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:149` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_post_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax post_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easyjobs-admin.php:150` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_sync_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sync_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_search_filter_candidates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax search_filter_candidates() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_search_filter_all_candidates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax search_filter_all_candidates() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_export_job_candidates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax export_job_candidates() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_invited_candidates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_invited_candidates() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_candidate_note`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_candidate_note() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_delete_candidate_note`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_candidate_note() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_delete_candidate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_candidate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_pending_candidates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_pending_candidates() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_delete_pending_candidate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_pending_candidate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_candidates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_candidates() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_company_jobs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_company_jobs() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_candidate_details`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax show_details() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_job_candidates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_job_candidates() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_candidates_id`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_ids() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_stream_resume`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax stream_resume() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_custom_fields`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_custom_fields() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_custom_field`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_custom_field() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_delete_custom_field`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_custom_field() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_attachments`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_attachments() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_upload_attachment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax upload_attachment() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_update_attachment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_attachment() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_delete_attachment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_attachment_file() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_stream_attachment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax stream_attachment() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_assessment_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_assessment_list() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_assign_candidate_assessment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax assign_candidate_assessment() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_update_candidate_assessment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_candidate_assessment() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-candidates.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_delete_candidate_assessment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_candidate_assessment() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-dashboard.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_company_stats`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax company_stats() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-dashboard.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_recent_applicants`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax recent_applicants() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-dashboard.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_recent_jobs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax recent_jobs() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-dashboard.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_analytics_info`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_analytics_info() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-dashboard.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_job_analytics_stats`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_analytics_stats() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-dashboard.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_active_jobs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax active_jobs() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-dashboard.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_candidate_limit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_candidate_limit() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_search_jobs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_search_results() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_job_create_meta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_job_create_meta() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_job_information`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_job_information() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_screening_question_meta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_screening_question_meta() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_screening_questions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_screening_questions() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_quiz_meta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_quiz_meta() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_quiz`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_quiz() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_change_job_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax change_job_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_job_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_job_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_required_fields`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_required_fields() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_delete_job`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_job() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_initial_job_templates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_initial_job_templates() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_duplicate_job`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax duplicate_job() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_jobs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_jobs() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_delete_screening_quiz`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_screening_quiz() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_pin_unpin_job`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax pin_unpin_job() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_create_state`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_state() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_create_city`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_city() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_company_info`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax company_info() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_jobs_for_block`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax jobs_for_block() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-jobs.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_company_details`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax company_details() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-pipeline.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_change_pipeline`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax change_pipeline() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-pipeline.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_pipeline`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_pipeline() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-pipeline.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_pipeline`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_pipeline() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-pipeline.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_pipeline_templates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_pipeline_template() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-pipeline.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_evaluation_question`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_evaluation_question() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-pipeline.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_delete_evaluation_question`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_evaluation_question() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-pipeline.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_question`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_evaluation_question() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-pipeline.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_question`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_question_set() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-pipeline.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_duplicate_question`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax duplicate_question_set() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-pipeline.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_save_assessment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_assessment() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-admin-pipeline.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_get_assessment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax get_assessment() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-easyjobs-notice.php:965` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easyjobs_black_friday_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax black_friday_notice_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/includes/class-easyjobs-admin-jobs.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-jobs.php
+++ b/admin/includes/class-easyjobs-admin-jobs.php
@@ -133 +133 @@
+			// FIX: esc_html( $jobs )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_json_encode(Easyjobs_Helper::get_success_response('', $jobs));
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-jobs.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-jobs.php
+++ b/admin/includes/class-easyjobs-admin-jobs.php
@@ -472 +472 @@
+			// FIX: esc_html( $jobs )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_json_encode(Easyjobs_Helper::get_success_response('', $jobs));
```

### ⚫ XSS — `admin/class-easyjobs-admin.php:1291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-easyjobs-admin.php
+++ b/admin/class-easyjobs-admin.php
@@ -1291 +1291 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `admin/class-easyjobs-admin.php:1340` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-easyjobs-admin.php
+++ b/admin/class-easyjobs-admin.php
@@ -1340 +1340 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( Easyjobs_Helper::get_generic_response( $response ) );
```

### ⚫ XSS — `admin/class-easyjobs-admin.php:1592` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-easyjobs-admin.php
+++ b/admin/class-easyjobs-admin.php
@@ -1592 +1592 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `admin/class-easyjobs-admin.php:1602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-easyjobs-admin.php
+++ b/admin/class-easyjobs-admin.php
@@ -1602 +1602 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-candidates.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-candidates.php
+++ b/admin/includes/class-easyjobs-admin-candidates.php
@@ -170 +170 @@
+// FIX: esc_html( $candidates )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(Easyjobs_Helper::get_success_response('success', $candidates));
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-candidates.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-candidates.php
+++ b/admin/includes/class-easyjobs-admin-candidates.php
@@ -210 +210 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-candidates.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-candidates.php
+++ b/admin/includes/class-easyjobs-admin-candidates.php
@@ -350 +350 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( Easyjobs_Helper::get_generic_response(
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-candidates.php:478` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-candidates.php
+++ b/admin/includes/class-easyjobs-admin-candidates.php
@@ -478 +478 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( Easyjobs_Helper::get_generic_response(
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-candidates.php:677` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-candidates.php
+++ b/admin/includes/class-easyjobs-admin-candidates.php
@@ -677 +677 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( Easyjobs_Helper::get_generic_response(
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-candidates.php:718` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-candidates.php
+++ b/admin/includes/class-easyjobs-admin-candidates.php
@@ -718 +718 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( Easyjobs_Helper::get_generic_response(
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-candidates.php:1005` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-candidates.php
+++ b/admin/includes/class-easyjobs-admin-candidates.php
@@ -1005 +1005 @@
+// FIX: esc_html( $candidates )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(Easyjobs_Helper::get_success_response('success', $candidates));
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-candidates.php:1298` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-candidates.php
+++ b/admin/includes/class-easyjobs-admin-candidates.php
@@ -1298 +1298 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( Easyjobs_Helper::get_generic_response( $response ) );
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-candidates.php:1332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-candidates.php
+++ b/admin/includes/class-easyjobs-admin-candidates.php
@@ -1332 +1332 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( Easyjobs_Helper::get_generic_response( $response ) );
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-jobs.php:605` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-jobs.php
+++ b/admin/includes/class-easyjobs-admin-jobs.php
@@ -605 +605 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-jobs.php:763` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-jobs.php
+++ b/admin/includes/class-easyjobs-admin-jobs.php
@@ -763 +763 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-jobs.php:770` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-jobs.php
+++ b/admin/includes/class-easyjobs-admin-jobs.php
@@ -770 +770 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-jobs.php:1121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-jobs.php
+++ b/admin/includes/class-easyjobs-admin-jobs.php
@@ -1121 +1121 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(Easyjobs_Helper::get_generic_response(
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-messages.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-messages.php
+++ b/admin/includes/class-easyjobs-admin-messages.php
@@ -139 +139 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( Easyjobs_Helper::get_generic_response( $response ) );
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-messages.php:215` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-messages.php
+++ b/admin/includes/class-easyjobs-admin-messages.php
@@ -215 +215 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( Easyjobs_Helper::get_generic_response( $response ) );
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-pipeline.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-pipeline.php
+++ b/admin/includes/class-easyjobs-admin-pipeline.php
@@ -84 +84 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `admin/includes/class-easyjobs-admin-pipeline.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-admin-pipeline.php
+++ b/admin/includes/class-easyjobs-admin-pipeline.php
@@ -277 +277 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `admin/includes/class-easyjobs-settings.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-settings.php
+++ b/admin/includes/class-easyjobs-settings.php
@@ -87 +87 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($response);
```

### ⚫ XSS — `admin/includes/class-easyjobs-settings.php:398` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-settings.php
+++ b/admin/includes/class-easyjobs-settings.php
@@ -398 +398 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($response);
```

### ⚫ XSS — `admin/includes/class-easyjobs-settings.php:794` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-settings.php
+++ b/admin/includes/class-easyjobs-settings.php
@@ -794 +794 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `admin/includes/class-easyjobs-settings.php:825` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-settings.php
+++ b/admin/includes/class-easyjobs-settings.php
@@ -825 +825 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `admin/includes/class-easyjobs-settings.php:854` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-easyjobs-settings.php
+++ b/admin/includes/class-easyjobs-settings.php
@@ -854 +854 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `admin/partials/easyjobs-admin-landing.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/easyjobs-admin-landing.php
+++ b/admin/partials/easyjobs-admin-landing.php
@@ -33 +33 @@
+												// FIX: esc_html( $_GET['user'] )   /* or esc_attr / wp_kses_post depending on context */
 												<form class="ej-company-create-form" data-user-key="<?php echo ! empty( $_GET['user'] ) ? esc_attr( $_GET['user'] ) : ''; ?>" data-nonce="<?php echo esc_attr( wp_create_nonce( 'easyjobs_create_company_nonce' ) ); ?>">
```

### ⚫ XSS — `admin/partials/easyjobs-candidate-details.php:588` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/easyjobs-candidate-details.php
+++ b/admin/partials/easyjobs-candidate-details.php
@@ -588 +588 @@
+											  // FIX: esc_html( $_GET['candidate-id'] )   /* or esc_attr / wp_kses_post depending on context */
 											  data-candidate-id="<?php echo ! empty( $_GET['candidate-id'] ) ? esc_attr( $_GET['candidate-id'] ) : ''; ?>">
```

### ⚫ XSS — `admin/partials/easyjobs-candidates-display.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/easyjobs-candidates-display.php
+++ b/admin/partials/easyjobs-candidates-display.php
@@ -16 +16 @@
+	// FIX: esc_html( $_GET['job-id'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" class="easyjobs-job-id" value="<?php echo esc_attr( wp_unslash( $_GET['job-id'] ) ); ?>">
```

### ⚫ XSS — `admin/partials/easyjobs-candidates-display.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/easyjobs-candidates-display.php
+++ b/admin/partials/easyjobs-candidates-display.php
@@ -40 +40 @@
+								   // FIX: esc_html( $_GET['job-id'] )   /* or esc_attr / wp_kses_post depending on context */
 								   href="<?php echo esc_url( admin_url( 'admin.php?page=easyjobs-admin&job-id=' . esc_attr( $_GET['job-id'] ) . '&view=pipeline' ) ); ?>"><?php esc_html_e( 'Pipeline', 'easyjobs' ); ?></a>
```

### ⚫ XSS — `admin/partials/easyjobs-candidates-display.php:225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/easyjobs-candidates-display.php
+++ b/admin/partials/easyjobs-candidates-display.php
@@ -225 +225 @@
+									  // FIX: esc_html( $_GET['job-id'] )   /* or esc_attr / wp_kses_post depending on context */
 									  data-job-id="<?php echo esc_attr( $_GET['job-id'] ); ?>">
```

### ⚫ XSS — `includes/class-easyjobs-helper.php:989` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-easyjobs-helper.php
+++ b/includes/class-easyjobs-helper.php
@@ -989 +989 @@
+					// FIX: esc_html( $_GET['page_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" id="page_id" name="page_id" value="<?php echo esc_attr($_GET['page_id']); ?>"/>
```

### ⚫ XSS — `includes/class-easyjobs-helper.php:1034` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-easyjobs-helper.php
+++ b/includes/class-easyjobs-helper.php
@@ -1034 +1034 @@
+					// FIX: esc_html( $_GET['page_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" id="page_id" name="page_id" value="<?php echo esc_attr($_GET['page_id']); ?>"/>
```

### ⚫ XSS — `includes/class-easyjobs-helper.php:1111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-easyjobs-helper.php
+++ b/includes/class-easyjobs-helper.php
@@ -1111 +1111 @@
+				// FIX: esc_html( $_GET['page_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" id="page_id" name="page_id" value="<?php echo esc_attr($_GET['page_id']); ?>"/>
```

---

```
======================================
Round Summary

Target:          easyjobs
Version:         2.8.1
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      81  FalsePositives(x-verified): 36
Root Cause:      header( 'Content-Disposition: ' . $disposition . '; filename="resume.pdf"' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
