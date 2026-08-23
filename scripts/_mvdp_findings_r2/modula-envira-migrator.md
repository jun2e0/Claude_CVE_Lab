# modula-envira-migrator v1.0.0 — A-type BAC (de-prioritized), no VDP-qualifying
2 wp_ajax_ handlers (no nopriv), missing current_user_can but gated by admin-scoped nonce
 'modula-importer' minted by PARENT Modula plugin (not in this codebase).
- Candidate 1 envira_gallery_import (class:136, nonce :149): serious sink (arbitrary post+postmeta
  DELETE by id when clean=delete :404-405; mass post_content REPLACE :312-317) BUT nonce is admin-tab
  minted -> not low-priv reachable from provable code. Would become B-type IF parent renders nonce to
  non-admin roles (unverifiable here). SQL all prepare/absint (no SQLi).
- Candidate 2 update_imported (:333, nonce :335): update_option('modula_importer') integer-only, trivial.
Neg: no SQLi/POI/RCE/SSRF/unauth/nopriv/rest. Both A-type per rule.
