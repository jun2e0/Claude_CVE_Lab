<?php
$ids = [];
foreach (["pending","on-hold","completed","cancelled","refunded"] as $st) {
  $o = wc_create_order();
  $o->add_product(wc_get_product(176), 1);
  $o->set_billing_first_name("V_".$st);
  $o->set_payment_method("btcpaygf_default");
  $o->calculate_totals();
  $o->set_status($st);
  $o->save();
  $ids[$st] = $o->get_id();
}
foreach ($ids as $st=>$id) echo $st."=".$id."\n";
