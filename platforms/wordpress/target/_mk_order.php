<?php
// create a simple guest WC order for dynamic PoC
$order = wc_create_order();
$order->set_billing_email('guestbuyer@example.com');
$order->set_status('processing');
$order->save();
echo "ORDERID=".$order->get_id()." CUSTOMER=".$order->get_customer_id()."\n";
