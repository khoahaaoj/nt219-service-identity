# Tests for policy.rego. Run: opa test policies/
package inventory_test

import data.inventory

# The one request the policy allows
test_order_doc_s01_duoc if {
    inventory.allow with input as {
        "caller": "spiffe://shop.test/order",
        "action": "read",
        "resource": "S01",
    }
}

# A valid service without permission. "== false" also proves the default exists.
test_billing_bi_tu_choi if {
    inventory.allow == false with input as {
        "caller": "spiffe://shop.test/billing",
        "action": "read",
        "resource": "S01",
    }
}

# A missing field must not match any rule
test_thieu_caller_bi_tu_choi if {
    inventory.allow == false with input as {
        "action": "read",
        "resource": "S01",
    }
}

# Order's permission covers neither another SKU nor another action
test_order_ngoai_pham_vi_bi_tu_choi if {
    not inventory.allow with input as {"caller": "spiffe://shop.test/order", "action": "read", "resource": "S02"}
    not inventory.allow with input as {"caller": "spiffe://shop.test/order", "action": "write", "resource": "S01"}
}

# IDs are compared in full, not by prefix
test_ten_gan_giong_bi_tu_choi if {
    not inventory.allow with input as {"caller": "spiffe://shop.test/order-evil", "action": "read", "resource": "S01"}
}
