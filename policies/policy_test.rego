package inventory_test

import data.inventory

test_order_doc_s01_duoc if {
    inventory.allow with input as {
        "caller": "spiffe://shop.test/order",
        "action": "read",
        "resource": "S01",
    }
}

test_billing_bi_tu_choi if {
    inventory.allow == false with input as {
        "caller": "spiffe://shop.test/billing",
        "action": "read",
        "resource": "S01",
    }
}

test_thieu_caller_bi_tu_choi if {
    inventory.allow == false with input as {
        "action": "read",
        "resource": "S01",
    }
}

test_order_ngoai_pham_vi_bi_tu_choi if {
    not inventory.allow with input as {"caller": "spiffe://shop.test/order", "action": "read", "resource": "S02"}
    not inventory.allow with input as {"caller": "spiffe://shop.test/order", "action": "write", "resource": "S01"}
}

test_ten_gan_giong_bi_tu_choi if {
    not inventory.allow with input as {"caller": "spiffe://shop.test/order-evil", "action": "read", "resource": "S01"}
}
