<?php
$o = wc_create_order();
$o->set_billing_first_name("Victim");
$o->set_billing_last_name("Customer");
$o->set_billing_email("victim@example.test");
$o->set_billing_address_1("12 Secret Lane");
$o->set_billing_city("Seoul");
$o->set_billing_phone("010-0000-1111");
$o->set_payment_method("btcpaygf_default");
$o->set_status("pending");
$o->save();
echo "ORDER_ID=".$o->get_id()."\n";
echo "ORDER_KEY=".$o->get_order_key()."\n";
echo "STATUS=".$o->get_status()."\n";
echo "PM=".$o->get_payment_method()."\n";
