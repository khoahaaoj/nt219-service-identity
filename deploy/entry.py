"""Create a registration entry or reset it to defaults. Reads `entry show -output json` from stdin, prints spire-server arguments."""

import json
import sys


def command(shown: dict, spiffe_id: str, parent_id: str, selectors: list[str]) -> list[str]:
    def as_id(value: dict) -> str:
        return f"spiffe://{value['trust_domain']}{value['path']}"

    wanted = {tuple(selector.split(":", 1)) for selector in selectors}
    same = [
        entry for entry in shown.get("entries", [])
        if as_id(entry["spiffe_id"]) == spiffe_id
        and as_id(entry["parent_id"]) == parent_id
        and {(s["type"], s["value"]) for s in entry["selectors"]} == wanted
    ]
    # Update an existing entry to drop any TTL changed by earlier tests
    args = ["update", "-entryID", same[0]["id"]] if same else ["create"]
    args += ["-spiffeID", spiffe_id, "-parentID", parent_id]
    for selector in selectors:
        args += ["-selector", selector]
    if not parent_id.endswith("/spire/server"):
        # SPIRE uses the first DNS name as the CN. Vault Cert Auth fails on an empty CN; access is still decided by the URI SAN.
        args += ["-dns", spiffe_id.rsplit("/", 1)[1]]
    return args


if __name__ == "__main__":
    spiffe_id, parent_id, *selectors = sys.argv[1:]
    print("\n".join(command(json.load(sys.stdin), spiffe_id, parent_id, selectors)))
