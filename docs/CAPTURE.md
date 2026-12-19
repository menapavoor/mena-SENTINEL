# Dedicated Linux capture helper

The native helper opens a raw socket on one compiled-in Ethernet or loopback
interface, rejects other real UIDs, then drops all capabilities and sets
`NoNewPrivs` before emitting frames. It uses receive-only code and never shares
its raw descriptor with the Scapy process. Scapy decodes frames and forwards
metadata to the API. The helper forwards up to 256 bytes per frame and preserves
the original wire length. Headers beyond that limit may be unavailable.

## Install on an authorized lab VM

Identify the authorized Ethernet interface and the numeric UID of the account
running SENTINEL. An administrator must approve and perform the installation.
Build from the checked-out project as an ordinary user, substituting the
authorized interface and UID below:

```sh
build_dir=$(mktemp -d)
./native/build-capture.sh lab0 "$(id -u)" "$build_dir/sentinel-capture-lab"
getcap "$build_dir/sentinel-capture-lab"
```

An authorized administrator installs the reviewed binary at a root-owned
location, then grants only that binary `CAP_NET_RAW`:

```sh
sudo install -D -o root -g root -m 0755 "$build_dir/sentinel-capture-lab" /usr/local/libexec/sentinel-capture
sudo setcap cap_net_raw=ep /usr/local/libexec/sentinel-capture
getcap /usr/local/libexec/sentinel-capture
```

The administrator should verify the intended interface and UID before granting
the capability. Rebuild and reinstall if either changes. The API and frontend
continue to run normally as the application user. Keep the capability off the
Python interpreter and disable the legacy launcher override when using the helper.
An administrator may use an alternate root-owned path via
`SENTINEL_CAPTURE_HELPER`.

Select the compiled-in interface in Live Monitoring. Generate only ordinary,
authorized traffic between isolated lab endpoints and verify the interface and
source in the event table. A parent execution policy such as `no_new_privs` or
a filesystem that ignores file capabilities can prevent the helper from gaining
its startup capability. Review the runtime with the lab administrator.

## Helper commands and limits

On Kali, the optional libcap2-bin package supplies getcap and setcap. The build step uses a temporary directory, the approved interface name and the numeric user ID printed by id. The first getcap should show no granted capability. The administrator installation copies the reviewed binary with root ownership and executable permissions. The final getcap checks the file capability. Use a Linux filesystem that supports file capabilities. A helper compiled for a different interface or user must be rebuilt.

The project's separate namespace smoke check uses the following command only in an approved Linux test lab with user and network namespaces enabled.

```bash
unshare --user --map-root-user --net .venv/bin/python native/smoke-veth.py
```

This runs the virtual Ethernet test in isolated user and network namespaces. It does not verify access to an external interface. If local policy disallows namespaces, leave the check to the lab administrator. No capture privileges are needed for the dashboard simulation.
