# download-monitor-learndash-integration v1.0.1 — CLEAN (thin bridge shim)
Filter-shim only: 0 wp_ajax/rest/admin_post/forms/settings/shortcodes of its own. No $wpdb/unserialize/eval/file-io/wp_remote.
5 filters (grant-only) fire only when DLM core + AAM + LearnDash active:
 - learndash_rule (:177-194) access-gating callback is GRANT-ONLY + membership-checked; unauth ($user->ID===0)
   skips the grant -> cannot grant access to non-member. $group_id=(int) (no IDOR-injection).
 - group/value/rest_variables: static trusted LearnDash data, json_encode (no XSS).
Real download enforcement lives in DLM-AAM CORE (different codebase, out of scope for this target).
Minor: :188 loose in_array(WP_User, [WP_User]) grant-only edge, no attacker path.
Neg: SQLi/RCE/POI/SSRF/IDOR/unauth-XSS all N/A (no request-handling endpoints).
