# Bootable USB installer (build design)

The release target is an amd64 hybrid installer ISO, **not** a raw disk or a Hyper-V export that the user must flash onto the Dell's internal disk. Boot the USB through the Dell boot menu. Ubuntu Server's Subiquity UI keeps storage and user creation interactive. An offline payload on the same ISO installs the appliance onto the selected disk. Remove USB and reboot to the SSD. Hyper-V is only the build/test platform.

## Build inputs

1. Verify the official Ubuntu 24.04 LTS Server ISO against Canonical's signed SHA256SUMS before passing its verified hash to the builder.
2. Stage a release payload with all needed Debian packages and their transitive dependencies, the verified OPNsense QCOW2, feature templates, pinned LibreNMS image archives, and a first-boot script. The offline APT repository and container images must work with no Internet. Do not copy the build VM's home directory, root passwords, SSH host keys, CA, capture files, logs, or databases.
3. A payload folder must contain SHA256SUMS and install-payload.sh. The latter verifies the manifest, checks that /target is a mounted installation root, and uses curtin to install the bundle into that root. First boot stops at secure local interface enrollment. No external WAN is enabled by default.
4. Run the ISO composer only in the build workspace. Check the ISO hybrid boot metadata and publish an external SHA-256 for the exact release bytes.

### Build the offline APT repository

In the isolated Noble amd64 builder, configure and authenticate the approved Ubuntu, Grafana and Zeek package sources and refresh their package indexes. Install the builder tools `apt-utils` and GnuPG there, not on the target. Use a dedicated private signing key in a mode-0700 GnuPG directory outside the payload. The following downloads (but does not install) selected packages and their dependencies:

```sh
sudo bash scripts/stage-offline-apt.sh /build/ngfw-payload/apt /root/ngfw-apt-signing SIGNER_FINGERPRINT
```

The script resolves from an empty package status so it doesn't omit libraries already cached on the builder, pins the requested package versions, signs an `InRelease` index, then resolves the same packages again using only the signed local repository. Only the public key belongs in the payload. Keep the private key and revocation material out of the ISO and Git. This is a closure check, not proof that the selected Ubuntu installer image and all package maintainer scripts work together in an offline install. The installer blocks immediate package service starts and masks the stack's default listeners until local enrollment establishes restricted bindings and unique credentials.

An optional root-owned `NGFW_BUILD_APT_CACHE` can save repeat downloads. The script reuses only files selected by APT whose size and SHA-256 match the authenticated package metadata. The lab test built a signed repository with 287 package archives, and the offline APT solver accepted all 25 requested pinned packages and their dependencies.

## Offline enrollment checkpoint

After preparing the verified stock OPNsense disk and offline APT and OCI assets, run the runtime staging script from the isolated builder:

```sh
bash scripts/stage-installer-runtime.sh /build/ngfw-payload
```

This includes the native OPNsense starter category provisioning helper and updates the payload manifest. Lists are not bundled. When commissioning the isolated firewall guest, use the packaged helper to stage disabled category rows scoped to the chosen test client. See [the category catalog](web-filtering-categories.md#starter-catalog-in-opnsense).

The integration test payload stages installer/firstboot.sh as /opt/ngfw/runtime/firstboot.sh and installs the management application code without a running service. At the installed system's local text or hypervisor serial console, use sudo /opt/ngfw/runtime/firstboot.sh status to see the lock state. Use sudo /opt/ngfw/runtime/firstboot.sh enroll-console to enter a unique management bootstrap password at the hidden prompt. SSH and remote shell enrollment are intentionally rejected. The script stores only the local password verifier and requires a password change before management access when the console is eventually enabled.

Enrollment leaves the system in console-enrolled-runtime-locked. It does not start the stock OPNsense guest, enable network managers or SSH, attach WAN/LAN interfaces, load LibreNMS, or expose other services. Keep physical network cables disconnected until explicit interface assignment and commissioning are implemented and validated. This is an installer-integration checkpoint, not a ready-to-run firewall image.

## Must pass before distributing the installer

- The installer boots from virtual removable media in the firmware mode the Dell supports; UEFI and legacy BIOS are different tests.
- Start with a physically separate blank test disk and a second sacrificial data disk. Show that the installer identifies the intended target, stops for selection and confirmation, and does not touch the second disk. Test cancel without changing either.
- Install with zero routes to external networks. Verify the payload manifest and first-boot setup, remove the installer, then cold boot twice from the destination disk only.
- Verify real client policy, log export, SNMP, NetFlow and dashboards from the installed disk, not from the old builder. Verify two installations do not share secrets.
- Once the exact Dell model and boot mode are known, test NIC identification, link, disk sizing, recovery access, and throughput before it handles your traffic.

Installer and Dell-hardware gates are pending. The composer only creates an ISO file and never writes to a physical device.

Sources: [Ubuntu interactive autoinstall](https://canonical-subiquity.readthedocs-hosted.com/en/latest/intro-to-autoinstall.html), [Canonical image verification](https://documentation.ubuntu.com/security/software-integrity/image-verification/), [Ubuntu USB writing](https://documentation.ubuntu.com/desktop/en/latest/how-to/create-a-bootable-usb-stick/).
