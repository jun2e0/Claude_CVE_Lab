<?php
update_option("betanet_epost_hfd_shipping_method", array("flat_rate","epost"));
update_option("betanet_epost_hfd_auth_token", "RT-DUMMY-TOKEN");
$o = wc_create_order();
$o->add_product(wc_get_product(176), 1);
$o->set_billing_first_name("Victim2"); $o->set_billing_last_name("Shopper");
$o->set_billing_email("victim2@example.test"); $o->set_billing_phone("010-9999-8888");
$o->set_shipping_first_name("Victim2"); $o->set_shipping_last_name("Shopper");
$o->set_shipping_address_1("77 Private Road"); $o->set_shipping_city("Busan");
$item = new WC_Order_Item_Shipping();
$item->set_method_title("Flat rate"); $item->set_method_id("flat_rate"); $item->set_total(5);
$o->add_item($item);
$o->calculate_totals(); $o->set_status("processing"); $o->save();
echo "HFD_ORDER_ID=".$o->get_id()."\n";
echo "SHIP_METHODS=".count($o->get_shipping_methods())."\n";
