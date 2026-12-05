# Docker plugin sandbox

Use a Linux Docker Engine with AppArmor enabled. The Compose example runs the panel with a non-root UID and GID. Docker's outer seccomp profile permits the mount and namespace operations Bubblewrap needs. AppArmor restricts those operations to the Bubblewrap child profile. The Worker starts with its own namespace seccomp filter.

Set the image, data path and numeric ownership in `.env` next to `compose.yml`. For an existing installation, use the owner of the existing panel data and back it up before changing ownership. For a fresh install, create the data directory with mode `0700` and the configured owner.

```dotenv
KOMARI_IMAGE=ghcr.io/r11234567/komari:<version>
KOMARI_DATA=/srv/komari/data
KOMARI_UID=1000
KOMARI_GID=1000
```

From this directory on the Docker host, install and load the AppArmor profile. The installed copy is loaded on system boot by the host's AppArmor service.

```sh
sudo install -m 0644 komari-plugin-docker.apparmor /etc/apparmor.d/komari-plugin-docker
sudo apparmor_parser -r /etc/apparmor.d/komari-plugin-docker
docker compose run --rm --no-deps komari /app/komari plugin-sandbox-check
docker compose up -d
```

The example publishes the panel HTTP port. Copy any existing reverse proxy, Agent ingress and environment settings into the Compose file before migrating. The AppArmor child-profile transition requires the container to start without Docker's `no-new-privileges` override. Bubblewrap sets that restriction itself before starting the Worker. If the host enforces that override for every container, use a native Linux panel to run plugins.

The host must allow unprivileged user namespaces through the loaded profile. If a host uses additional namespace restrictions, check the kernel audit log and run the sandbox check again after applying its policy.
