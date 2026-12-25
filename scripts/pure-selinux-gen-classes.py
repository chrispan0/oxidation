#!/usr/bin/env python3
"""Regenerate selinux/pure/classes.conf, the kernel SELinux
class/permission ABI table the Pure policy compiles against.

Class and permission names are the kernel class-mapping ABI,
not policy: the donor kernel maps them by name and ignores
names it does not know, so generating from a newer host policy
is safe. Run on a host with python3-setools and a targeted
policy binary:

    scripts/pure-selinux-gen-classes.py \
        [/etc/selinux/targeted/policy/policy.35] \
        > selinux/pure/classes.conf

Ordering matters to checkpolicy: class declarations, initial
SID declarations (kernel SECINITSID order), common permission
sets, then class permission definitions.
"""
import sys

import setools

INITIAL_SIDS = (
    "kernel security unlabeled fs file file_labels init "
    "any_socket port netif netmsg node igmp_packet icmp_socket "
    "tcp_socket sysctl_modprobe sysctl sysctl_fs sysctl_kernel "
    "sysctl_net sysctl_net_unix sysctl_vm sysctl_dev kmod policy "
    "scmp_packet devpts"
).split()

# Kernel classes host targeted policies may not define but the
# donor kernel (6.12) can check.
EXTRA_CLASSES = [
    "class lockdown { confidentiality integrity availability }",
    "class memfd_file inherits file { entrypoint execute_no_trans }",
]


def main() -> int:
    source = sys.argv[1] if len(sys.argv) > 1 else (
        "/etc/selinux/targeted/policy/policy.35"
    )
    policy = setools.SELinuxPolicy(source)
    classes = sorted(policy.classes(), key=str)
    print("# SELinux security classes and permissions: the kernel ABI table.")
    print("# Generated from a host targeted policy binary with python3-setools")
    print("# (scripts/pure-selinux-gen-classes.py); class and permission names")
    print("# are the kernel class-mapping ABI, not policy. Regenerate when the")
    print("# donor kernel gains classes; extra classes/permissions the donor")
    print("# kernel does not know are ignored by its name-based mapping.")
    print()
    for cls in classes:
        print(f"class {cls}")
    for extra in EXTRA_CLASSES:
        print(f"class {extra.split()[1]}")
    print()
    print("# Initial SIDs in kernel SECINITSID order; do not reorder.")
    for sid in INITIAL_SIDS:
        print(f"sid {sid}")
    print()
    for common in sorted(policy.commons(), key=str):
        perms = " ".join(sorted(str(perm) for perm in common.perms))
        print(f"common {common} {{ {perms} }}")
    print()
    for cls in classes:
        perms = " ".join(sorted(str(perm) for perm in cls.perms))
        try:
            common = str(cls.common)
        except Exception:
            common = None
        if common and perms:
            print(f"class {cls} inherits {common} {{ {perms} }}")
        elif common:
            print(f"class {cls} inherits {common}")
        elif perms:
            print(f"class {cls} {{ {perms} }}")
        else:
            print(f"class {cls} {{ }}")
    print()
    print("# Kernel classes the host targeted policy does not define but the")
    print("# donor kernel (6.12) can check. Permission names are the kernel")
    print("# mapping table entries; unused names are ignored.")
    for extra in EXTRA_CLASSES:
        print(extra)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
