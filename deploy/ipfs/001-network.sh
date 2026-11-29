#!/bin/sh
set -eu

# Keep the administrative RPC API private to the shared container namespace.
ipfs config Addresses.API /ip4/127.0.0.1/tcp/5001

# Avoid colliding with the IAO API listener; the gateway is not host-published.
ipfs config Addresses.Gateway /ip4/127.0.0.1/tcp/8181
ipfs config --json Gateway.NoFetch true
