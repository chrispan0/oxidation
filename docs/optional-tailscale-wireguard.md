# Optional Tailscale / WireGuard (staged, off by default)

Approved as an operator option for server fleets. Rules:

- Neither is in the base image and neither is ever auto-enabled,
  auto-joined, or pre-keyed. No auth keys in images, answer files,
  or cloud-init examples, ever.
- Operator installs the package layer, then enables the unit and
  supplies credentials interactively or via their own secret store.
- WireGuard is the dependency-free path (kernel module, `wg-quick`);
  Tailscale is the managed path. Pick one per host; running both is
  unsupported.
- Firewall stays ssh+cockpit by default; a VPN interface does not
  widen exposed services. Management ports bind to the VPN interface
  only if the operator explicitly configures that.
- SELinux stays enforcing with either option; a policy denial is a
  bug to fix, not a reason to set permissive.

Staged only: no unit files ship in the image yet. Landing gate is a
tested optional-layer recipe plus a firewall/SELinux check in CI.
