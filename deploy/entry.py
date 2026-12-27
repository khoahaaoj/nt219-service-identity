"""Build the spire-server arguments that create or reset a registration entry.

A registration entry tells SPIRE which SPIFFE ID to issue to workloads that match its selectors.
deploy/up.sh runs this script so that deploying again updates an entry instead of duplicating it.

Usage:
    spire-server entry show -spiffeID ID -output json | python3 entry.py ID PARENT_ID SELECTOR...

Prints one argument per line, to be passed to "spire-server entry".
"""

import json
import sys


def command(shown: dict, spiffe_id: str, parent_id: str, selectors: list[str]) -> list[str]:
    """Return the arguments that create the entry, or reset it if it already exists.

    Args:
        shown: Parsed output of "entry show -output json".
        spiffe_id: SPIFFE ID to issue.
        parent_id: SPIFFE ID of the agent, or of the server for a node entry.
        selectors: Selectors written as "type:value", for example "k8s:sa:order".

    Returns:
        Arguments for "spire-server entry", starting with "create" or "update".
    """

    def as_id(value: dict) -> str:
        """Turn SPIRE's {"trust_domain", "path"} object into a SPIFFE ID string."""
        return f"spiffe://{value['trust_domain']}{value['path']}"

    # Split at the first ":" only, because the value may contain more, as in "k8s:sa:order"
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
    if not parent_id.endswith("/spire/server"):  # a workload entry, not the agent's node entry
        # SPIRE uses the first DNS name as the CN. Vault Cert Auth fails on an empty CN; access is still decided by the URI SAN.
        args += ["-dns", spiffe_id.rsplit("/", 1)[1]]
    return args


if __name__ == "__main__":
    spiffe_id, parent_id, *selectors = sys.argv[1:]
    print("\n".join(command(json.load(sys.stdin), spiffe_id, parent_id, selectors)))
