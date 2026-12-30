"""System packages and Docker, applied to this machine by pyinfra.

`gerefa.setup` runs this in pyinfra's own environment, so it can't import gerefa.
It has a folder to itself because pyinfra loads any `config.py` beside it.
"""

import json
import os

from pyinfra.operations import apt, brew, pacman, server, systemd

wanted = json.loads(os.environ["GEREFA_SYSTEM"])
manager = wanted["manager"]
packages = wanted["packages"]
# A dry run must not ask for a password.
as_root = wanted["sudo"]

if packages:
    name = f"Install {', '.join(packages)}"
    if manager == "brew":
        brew.packages(name=name, packages=packages)
    elif manager == "pacman":
        pacman.packages(name=name, packages=packages, _sudo=as_root)
    elif manager == "apt":
        apt.packages(name=name, packages=packages, update=as_root, _sudo=as_root)

if wanted["extrepo_mise"]:
    # Debian and Ubuntu don't package mise. extrepo has its repository and key.
    server.shell(
        name="Add mise's package repository and install mise",
        commands=["extrepo enable mise && apt-get update && apt-get install -y mise"],
        _sudo=as_root,
    )

if wanted["docker_user"]:
    server.shell(
        name=f"Let {wanted['docker_user']} use Docker, which gives root access",
        commands=[f"usermod -aG docker {wanted['docker_user']}"],
        _sudo=as_root,
    )
if wanted["docker_service"]:
    systemd.service(
        name="Start Docker, now and at boot",
        service="docker.service",
        running=True,
        enabled=True,
        _sudo=as_root,
    )
