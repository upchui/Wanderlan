# Security

## Reporting a vulnerability

Please report it privately, not in an issue or a pull request:
[Report a vulnerability](https://github.com/upchui/Wanderlan/security/advisories/new)
(on GitHub: the tab Security, then "Report a vulnerability"). Only the
maintainers see the report, and the conversation about it stays there until
a fix is published. You need a GitHub account.

Helpful in a report:

* the version (`wanderlan --version`), the kernel and the distribution;
* what an attacker needs (a device in a VLAN, a site of the network, a
  user of the box, the line between two sites) and what they get;
* the steps, or the place in the code.

Leave out keys, invitation codes and backups. The [support
bundle](docs/troubleshooting.md#support-bundle) has no keys in it, but the
names and addresses of your network: read it before you attach it.

## Versions

Fixes go into the newest version in the [APT
repository](README.md#installation) only. 1.5.3 and 1.3.31, the last
versions for [older kernels](docs/installation.md#older-kernels), get no
changes any more.
