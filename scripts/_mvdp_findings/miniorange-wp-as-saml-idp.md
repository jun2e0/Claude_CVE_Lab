# miniorange-wp-as-saml-idp v2.0.0 — CLEAN (notable no-op, non-exploitable)
NOTABLE (vendor note, not submittable): inbound AuthnRequest signature verify is a no-op
 handler/ReadRequestHandler.php:196 mo_idp_validate_signature_in_request returns true.
 NOT exploitable: (1) inbound SP->IdP sig is optional; (2) ACS overwritten with registered SP DB value
 (ReadRequestHandler.php:139-140, unknown issuer throws); (3) assertion subject bound to wp_get_current_user
 (GenerateResponse.php:127), no request param injects username.
FPs cleared: XXE defended (mo_idp_safe_load_xml MoIDPUtility.php:506-535: external_entity_loader(null),
 LIBXML_NONET, rejects DOCTYPE) on both unauth SAMLRequest decode + admin metadata import.
 SQLi prepared (MoDbQueries 294/331/344/357). RelayState/ACS XSS escaped (SendResponseHandler 190-213).
 SSRF metadata fetch admin+nonce (A-type). Option-write manage_options+nonce. POI n/a (no unserialize).
