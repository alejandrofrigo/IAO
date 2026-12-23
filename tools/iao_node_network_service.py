#!/usr/bin/env python3
"""Initialize durable node-network state once, then run its service loop."""

from tools.iao_node_network_engine import CFG, DB, initialize, serve


def main() -> None:
    # Preserve an existing node identity/configuration. Initialize only missing state.
    if not CFG.exists() or not DB.exists():
        initialize()
    serve()


if __name__ == "__main__":
    main()
