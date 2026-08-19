# VDP round ledger — band 10k-1M, seed 34116 (2026-08-19)

Mode: VDP (fanout, 20 targets read at Claude depth). Backstop scan: all surface=0.0, engine1/1b/2/4/7 candidates=0; engine8 sweep flagged trustpilot(6 ep/1 NO-GUARD), smk(1).
Read path: 9 via subagents (completed) + 2 inline + 9 finished inline as Claude engine1 after session-limit terminated their agents mid-analysis (used their concrete progress notes as leads).

## Final verdicts (20/20 read at Claude depth)

| # | slug | ver | verdict | basis |
|---|------|-----|---------|-------|
| 1 | options-framework | 1.8.5 | NO FINDING | all classes require'd only after current_user_can('edit_theme_options') at init; no ajax/rest/admin-post; Settings API save (nonce+manage_options) |
| 2 | easy-video-player | 1.2.2.14 | NO FINDING | shortcode evp_embed_video: src/poster esc_url, width/id/class esc_attr (L315/322/346/368/384) |
| 3 | acf-better-search | 4.5.1 | NO FINDING | search SQL uses _real_escape/esc_like in quoted LIKE (Where.php:129, Join.php:117); extract($params)=template loader; notice-dismiss ajax trivial type-A |
| 4 | date-time-picker-for-contact-form-7 | 1.1.1 | NO FINDING | pure asset loader + esc'd plugin_row_meta; no input processing (INLINE) |
| 5 | ai-provider-for-openai | 1.1.0 | NO FINDING | library; ZERO http input sources; sole hook=init register; hardcoded api.openai.com; transport in unbundled dep |
| 6 | disable-wp-notification | 4.2 | NO FINDING | admin-only, self-scoped meta/transient; hardcoded option writes; handlers enforce manage_options |
| 7 | scriptless-social-sharing | 3.3.1 | NO FINDING | shortcode atts all kses'd (before/after/inner via kses_string wp_kses allowlist strong/em/span/div; heading kses'd; buttons whitelisted) |
| 8 | wp-date-and-time-shortcode | 2.7.1 | NO FINDING | getDateTime blanks any att value containing <...> (L200-201) + type-coerce; date() not RCE; output in body ctx |
| 9 | printfriendly | 5.5.12 | NO FINDING | settings save check_admin_referer('pf-options'); no ajax/nopriv/rest/remote (print is client-side JS); shortcode=static button |
| 10 | smk-sidebar-generator | 3.6.0 | NO FINDING | admin-gated; nonce scoped to plugin admin page. N-DAY: v<=3.5.2 shortcode extract()+XSS (fixed 3.6.0 per changelog) |
| 11 | rewrite-rules-inspector | 1.6.0 | NO FINDING | $_GET[s] sanitize_text_field+esc_attr; flush/download check_admin_referer+manage_options; WP_List_Table admin page |
| 12 | trustpilot-reviews | 3.16.0 | NO FINDING | 6 AJAX admin-gated (manage_options/admin-only nonce); hardcoded invitejs.trustpilot.com (no SSRF). DiD: reload_settings is_admin()-only returns public ver |
| 13 | login-logout-menu | 1.5.2 | NO FINDING | REQUEST_URI -> wp_login_url/wp_logout_url (core urlencodes redirect) + esc_url on nav path; core wp_safe_redirect blocks open-redirect |
| 14 | make-section-column-clickable-elementor | 2.4.1 | NO FINDING | outbound=Appsero SDK to hardcoded host; DORMANT unregistered refresh_license_api (no nonce/cap) not reachable here |
| 15 | favicon-rotator | 1.3.0 | NO FINDING | save gated current_user_can('edit_theme_options')+check_admin_referer (model.php:509/514); icons=attachment IDs sanitize_text_field |
| 16 | meta-generator-and-version-info-remover | 17.1 | NO FINDING | Settings API (options.php manage_options+nonce); L209 unescaped textarea = admin self-XSS DiD only |
| 17 | hide-categories-products-woocommerce | 1.3.0 | NO FINDING | posts_search esc_sql+esc_like (core pattern); toggle admin_post nonce-gated to category-managers, impact=hide/show cat (trivial, no boundary crossed) |
| 18 | radio-buttons-for-taxonomies | 2.4.7 | NO FINDING | term writes gated edit_terms+nonce; no SQL/curl/unserialize; REST fields read-only |
| 19 | breadcrumbs-divi-module | 2.0.0 | CANDIDATE (unconfirmed) | see below |
| 20 | disable-real-mime-check | 1.0 | NO FINDING | wp_check_filetype_and_ext filter; ext whitelist (get_allowed_mime_types) intact; no attacker ext control; WP4.7 shim (INLINE) |

## CANDIDATE — breadcrumbs-divi-module 2.0.0 (code-review only, NOT dynamically confirmed)
- **Class:** potential stored XSS (author/contributor via Divi Builder).
- **Path:** D4 legacy render `LWP_DiviBreadcrumbs::render()` reads `$this->props['home_link']` RAW (includes/modules/DiviBreadcrumbs/DiviBreadcrumbs.php:141) -> `lwp_get_hansel_and_gretel_breadcrumbs(...,$home_link)` -> echoed into `href="' . $home_link . '"` with NO esc_url/esc_attr (divi-breadcrumbs.php:592 and :599).
- **Asymmetry (why suspicious):** the D5 render path escapes the same value: `esc_url_raw($attrs['homeLink']...)` (divi-5/server/index.php:257). Vendor escapes in D5, not in D4.
- **Field:** `home_link` type='text', shown when use_custom_home_link='on' (DiviBreadcrumbs.php:82-91). Set in Divi Builder (edit_posts-ish).
- **BLOCKED on dynamic confirmation:** module `extends ET_Builder_Module` -> only loads under the Divi theme (commercial), which is NOT in the lab (twentytwentyfive). Cannot verify whether ET_Builder framework HTML-encodes the attribute on save (which would neutralize breakout) without Divi. => report as code-review observation, recommend vendor add esc_url() to D4 path; do NOT claim confirmed.
- **RCE chain (user ask):** IF real, contributor stored-XSS -> admin views page -> admin-context JS -> create admin / edit plugin file = RCE. Doubly contingent (XSS unconfirmed + needs admin view). Not demonstrated.

## RCE reachability summary (user ask: do any derived items reach RCE?)
NO unauth/low-priv path to RCE found. No request-reachable SQLi, file-upload-with-exec-ext, LFI include, POI unserialize, or dynamic callback. All option writes are admin-gated (options-framework, favicon-rotator, disable-wp-notification, meta-generator) = no privilege escalation. Only theoretical chain = breadcrumbs-divi XSS->admin->RCE, unconfirmed.

## n-day observations (not current-version findings)
- smk-sidebar-generator <=3.5.2: shortcode extract() + reflected/stored XSS (fixed 3.6.0 per changelog).

## Dynamic testing: NONE this round (no confirmed finding required engine3; breadcrumbs candidate blocked by missing Divi theme). Lab: no target plugin activated.
