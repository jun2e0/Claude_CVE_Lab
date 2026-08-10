<?php
// Seed test data for order-tracking dynamic verification.
// Creates 2 customers + 2 orders. Prints tracking numbers.
global $ewd_otp_controller, $wpdb;

if ( ! isset( $ewd_otp_controller ) ) {
    echo "controller missing\n"; exit;
}

// Ensure email-verification is default (false) — do not override on purpose.
$settings = get_option( 'ewd_otp_settings', array() );
echo "email-verification setting = " . var_export( $ewd_otp_controller->settings->get_setting( 'email-verification' ), true ) . "\n";

// Customer A
$cust_a = new ewdotpCustomer();
$cust_a->name  = 'Alice Victim';
$cust_a->email = 'alice@example.test';
$cust_a->wp_id = 0;
$cust_a->insert_customer();
echo "customer_a id={$cust_a->id} number={$cust_a->number}\n";

// Customer B
$cust_b = new ewdotpCustomer();
$cust_b->name  = 'Bob Victim';
$cust_b->email = 'bob@example.test';
$cust_b->wp_id = 0;
$cust_b->insert_customer();
echo "customer_b id={$cust_b->id} number={$cust_b->number}\n";

// Trigger copy_customer_id_to_number_field (runs on create_tables during activation, but re-run for our newly seeded rows if number empty)
$ewd_otp_controller->customer_manager->copy_customer_id_to_number_field();

$row_a = $wpdb->get_row( "SELECT Customer_ID, Customer_Number, Customer_Email FROM {$wpdb->prefix}EWD_OTP_Customers WHERE Customer_ID={$cust_a->id}" );
$row_b = $wpdb->get_row( "SELECT Customer_ID, Customer_Number, Customer_Email FROM {$wpdb->prefix}EWD_OTP_Customers WHERE Customer_ID={$cust_b->id}" );
echo "after copy_customer_id_to_number_field:\n";
echo "  A: id={$row_a->Customer_ID} number={$row_a->Customer_Number} email={$row_a->Customer_Email}\n";
echo "  B: id={$row_b->Customer_ID} number={$row_b->Customer_Number} email={$row_b->Customer_Email}\n";

// Order for A
$order_a = new ewdotpOrder();
$order_a->name           = 'Order for Alice';
$order_a->number         = 'OTP-ALICE-' . mt_rand(1000,9999);
$order_a->email          = 'alice@example.test';
$order_a->customer       = $cust_a->id;
$order_a->display        = 1;
$order_a->status         = 'Received';
$order_a->external_status= 'Received';
$order_a->customer_notes = 'ORIGINAL_NOTE_ALICE';
$order_a->insert_order();
echo "order_a id={$order_a->id} tracking={$order_a->number} note=ORIGINAL_NOTE_ALICE\n";

// Order for B
$order_b = new ewdotpOrder();
$order_b->name           = 'Order for Bob';
$order_b->number         = 'OTP-BOB-' . mt_rand(1000,9999);
$order_b->email          = 'bob@example.test';
$order_b->customer       = $cust_b->id;
$order_b->display        = 1;
$order_b->status         = 'Received';
$order_b->external_status= 'Received';
$order_b->customer_notes = 'ORIGINAL_NOTE_BOB';
$order_b->insert_order();
echo "order_b id={$order_b->id} tracking={$order_b->number} note=ORIGINAL_NOTE_BOB\n";
