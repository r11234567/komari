# Docker plugin sandbox

The Docker image includes Bubblewrap and the matching host policy files. Docker applies the outer seccomp and AppArmor policies at container creation. Install the AppArmor profile and point Compose to the supplied seccomp file on the Docker host.

For one-shot setup on a Linux Docker host, run the bundled `setup-docker-sandbox.sh` script (or `bash install-komari.sh --docker-sandbox`):

```sh
sudo bash ./setup-docker-sandbox.sh --dir /opt/komari-plugin-sandbox --image 'ghcr.io/r11234567/komari:<version>' --data /srv/komari/data
```

Export the files manually from the exact image tag you deploy if you prefer step-by-step inspection. The container used here stays stopped.

```sh
container=$(docker create 'ghcr.io/r11234567/komari:<version>')
docker cp "$container:/usr/share/komari-plugin-sandbox" ./komari-plugin-sandbox
docker rm "$container"
cd komari-plugin-sandbox
```

The native Linux panel can also export the files with `komari plugin-sandbox-files ./komari-plugin-sandbox`. Choose a new directory to review policy changes when upgrading.

Use a Linux Docker Engine with AppArmor enabled. The Compose example runs the panel with a non-root UID and GID. The outer seccomp profile permits the mount and namespace operations Bubblewrap needs. AppArmor restricts those operations to the Bubblewrap child profile. The Worker starts with its own namespace seccomp filter.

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

## Native Linux

Linux release and snapshot binaries include a static Bubblewrap launcher. An installed root-owned, non-setuid `/usr/bin/bwrap` takes precedence so the host can supply an updated package or apply a policy tied to that path. Source builds without the `bundled_bubblewrap` build tag require that installed launcher. Run `komari plugin-sandbox-check` as the panel account to verify that the host permits the Worker to start.
