# Build the Oxidation SELinux policy package (oxidation.pp).
# Requires selinux-policy-devel (refpolicy headers + devel Makefile),
# available in an EL10 build container; not installed on every dev host.
# Usage: make -C selinux        # builds oxidation.pp
#        make -C selinux clean
DEVEL_MAKEFILE := /usr/share/selinux/devel/Makefile

ifeq ($(wildcard $(DEVEL_MAKEFILE)),)
all:
	@echo "selinux-policy-devel not found ($(DEVEL_MAKEFILE) missing)."
	@echo "Build inside an EL10 container, e.g.:"
	@echo "  podman run --rm -v .:/src:Z -w /src/selinux <el10-image> sh -c 'dnf install -y selinux-policy-devel && make'"
	@exit 1
else
include $(DEVEL_MAKEFILE)
endif
