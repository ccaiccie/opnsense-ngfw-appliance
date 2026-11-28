# Bootable USB installer (build design)

The release target is an amd64 hybrid installer ISO, **not** a raw disk or a Hyper-V export that the user must flash onto the Dell's internal disk. Boot the USB through the Dell boot menu. Ubuntu Server's Subiquity UI keeps storage and user creation interactive. An offline payload on the same ISO installs the appliance onto the selected disk. Remove USB and reboot to the SSD. Hyper-V is only the build/test platform.

## Build inputs

1. Verify the official Ubuntu 24.04 LTS Server ISO against Canonical's signed SHA256SUMS before passing its verified hash to the builder.
2. Stage a release payload with all needed Debian packages and their transitive dependencies, the verified OPNsense QCOW2, feature templates, pinned LibreNMS image archives, and a first-boot script. The offline APT repository and container images must work with no Internet. Do not copy the build VM's home directory, root passwords, SSH host keys, CA, capture files, logs, or databases.
3. A payload folder must contain SHA256SUMS and install-payload.sh. The latter verifies the manifest, checks that /target is a mounted installation root, and uses curtin to install the bundle into that root. First boot stops at secure local interface enrollment. No external WAN is enabled by default.
4. Run the ISO composer only in the build workspace. Check the ISO hybrid boot metadata and publish an external SHA-256 for the exact release bytes.

## Must pass before distributing the installer

- The installer boots from virtual removable media in the firmware mode the Dell supports; UEFI and legacy BIOS are different tests.
- Start with a physically separate blank test disk and a second sacrificial data disk. Show that the installer identifies the intended target, stops for selection and confirmation, and does not touch the second disk. Test cancel without changing either.
- Install with zero routes to external networks. Verify the payload manifest and first-boot setup, remove the installer, then cold boot twice from the destination disk only.
- Verify real client policy, log export, SNMP, NetFlow and dashboards from the installed disk, not from the old builder. Verify two installations do not share secrets.
- Once the exact Dell model and boot mode are known, test NIC identification, link, disk sizing, recovery access, and throughput before it handles your traffic.

Installer and Dell-hardware gates are pending. The composer only creates an ISO file and never writes to a physical device.

Sources: [Ubuntu interactive autoinstall](https://canonical-subiquity.readthedocs-hosted.com/en/latest/intro-to-autoinstall.html), [Canonical image verification](https://documentation.ubuntu.com/security/software-integrity/image-verification/), [Ubuntu USB writing](https://documentation.ubuntu.com/desktop/en/latest/how-to/create-a-bootable-usb-stick/).
