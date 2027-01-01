**English** · [Français](README.md)

# Ipnoria

**A complete DDI appliance — DNS, DHCP, IPAM, 802.1X network access and PKI — that installs itself from an ISO and is managed from a web console.**

Do you still keep your addresses in a spreadsheet, run DNS and DHCP on Windows servers, and secure your corporate Wi-Fi with an NPS and a certificate authority (AD CS) nobody dares to touch? Ipnoria brings all of it together in **a single Ubuntu appliance**, built on proven components (BIND 9, Kea, FreeRADIUS, EJBCA, PostgreSQL, Patroni) with a console that makes them readable.

![IPAM: the network tree, with occupancy and VLANs (dark theme)](docs/img/console-ipam-reseaux-sombre.png)

## Why Ipnoria

- **Installed from a single ISO, nothing downloaded on first boot.** One ISO (BIOS + UEFI) installs everything, and the same ISO upgrades an existing installation while keeping your data.
- **One source of truth.** Allocating an address in IPAM creates the DNS record (A/AAAA and PTR) and the DHCP reservation in the same transaction, **applied live** in about a second, without publishing what others are preparing; network templates apply the DHCP scope, options and naming rule when a network is created.
- **You can make mistakes safely.** A restore point is created before every configuration change, deployment or import; network changes roll back by themselves if you do not confirm them; the database can be restored to a given minute (PITR).
- **Corporate Wi-Fi and VPN without AD CS or NPS.** RADIUS (FreeRADIUS) driven from the console, access rules by Active Directory group (nested groups included), EAP-TLS, PEAP, EAP-TTLS and a second factor, with a simulation before deployment.
- **A built-in PKI.** Authorities, certificates, revocation (CRL), SCEP for network devices, publication in Active Directory, and **workstation certificates issued automatically**: the key stays on the workstation, which authenticates with its computer account.
- **End-to-end high availability.** Two data nodes and a witness: PostgreSQL (Patroni + etcd), Kea load-balancing, BIND primary/secondary, a virtual address (Keepalived) that follows the leader, RADIUS and PKI that follow the cluster, and a **guided, measured switchover** from the console.
- **Leave Active Directory on the server side, keep your workstations.** One Samba AD domain controller per data node: it **joins your existing domain**, replicates accounts, passwords and computers, takes over the roles, then the Windows controllers are retired (AD CS and NPS included). Windows workstations are untouched. **Experimental** module: verified against real Samba controllers, not yet against Windows Server. See the [migration runbook](docs/MIGRATION-RUNBOOK.md) (French).
- **Leave your current tools without starting over.** Import Windows Server DHCP/DNS exports, read Active Directory directly, import from NetBox, import an existing NPS, discover the network.
- **Secure by construction.** Verified supply chain (signatures and checksums), unprivileged console, separate and controlled privileged application, nftables firewall, encrypted secrets, full audit log, export to a SIEM, OpenID Connect SSO and API tokens.

> Status: development version **0.27.2**. The Samba AD domain controller is experimental (see above).

## The console in pictures

Screenshots of the real console (version 0.18.0; the interface has evolved since) with fictitious demonstration data.

### All your addresses, with names, MACs and DNS aliases

![IPAM: address list with status, MAC, aliases and owner](docs/img/console-ipam-adresses.png)

### DNS that follows IPAM

![DNS: records of a zone, with type, TTL and protection](docs/img/console-dns-enregistrements.png)

### DHCP: ranges and reservations per network

![DHCP: address ranges and reservations of a network](docs/img/console-dhcp-reservations.png)

### Network access: readable rules, played from top to bottom

![RADIUS: access rules by account type, group and device](docs/img/console-radius-regles.png)

The console itself is in French and English.

## What the console contains

HTTPS web console in French and English, light and dark themes, addressable tabs, global search (`Ctrl+K`).

| Module | What you do there |
|---|---|
| **IPAM** | Overlapping IP spaces, containers / networks / pools, VLANs, templates, naming rules, labels, ghost addresses, network discovery, external sources (NetBox) |
| **DNS** (BIND 9) | Primary, secondary and forward zones, views, records, reverse zones, history with rollback, consistency check, response rate limiting (RRL) |
| **DHCP** (Kea) | Scopes, ranges, reservations, client classes, leases, high availability |
| **DNS filtering** | Pi-hole-style cockpit (query log, top lists, one-click allow/block, pause), hosts / domains / adblock lists, DNS tunnel detection |
| **Network access** (RADIUS) | Wi-Fi, VPN and switch clients, Active Directory directory, EAP-TLS, password (PEAP, EAP-TTLS), second factor, access rules with simulation, authentication log |
| **PKI** (EJBCA) | Authorities and CRLs, certificates, SCEP, publication in AD, workstation certificates, backup, updates |
| **Domain controller** (Samba AD, experimental) | Join an existing domain or create a new one, one controller per node, replication, roles that follow the cluster master, SYSVOL copied from the PDC emulator with conflicts resolved policy by policy, signed time, domain DHCP options, source AD compatibility report, removal of a vanished controller |
| **Import / AD** | Windows DHCP/DNS exports, zone transfer, LDAP, NetBox, NPS |
| **Cluster** | State, hot settings (virtual address, dedicated network, certificates renewed without interruption), guided switchover test |
| **System** | Alerts (43 rules, silencing, signed webhook, e-mail), scheduled backups and point-in-time restore, online updates with automatic rollback, firewall |

## Quick start

```bash
git clone <repository-URL> ddibuntu && cd ddibuntu
tools/build-console.sh          # Node 22 or Docker; builds webui/.output
./build-ddibuntu.sh             # macOS/Windows: through Docker; Linux: native (root) or Docker
```

Without cloning: download the single file `build-ddibuntu.sh` (or `build-ddibuntu.ps1` on Windows) from a *release*. Details, corporate proxies and a VMware trial: [docs/INSTALL.md](docs/INSTALL.md) (in French).

## Repository layout

```
build-ddibuntu.sh        entry point: builds the ISO (repository mode, or single release file)
src/rootfs/              files installed on the appliance (wizard, menu, firewall, rollback, systemd units…)
src/iso/                 unattended installation (Subiquity) and late-commands script
src/ps1/                 template of the Windows launcher
src/VERSION              single version number
webui/                   web console (Nuxt 4 + Nuxt UI 4, Nitro server, PostgreSQL)
tools/                   console build, single file, test databases, translations
tests/                   shell batteries b01..b22 (system, ISO, QEMU, cluster, backups); webui/tests: vitest
docs/                    architecture, installation, tests, release (in French)
```

## Development

| Need | Command |
|---|---|
| Build the console | `make console` |
| Typing and console unit tests | `make test-unit` |
| Console end-to-end tests (PostgreSQL) | `tools/setup-test-db.sh` then `make test-e2e` |
| Shell batteries (Linux, root, QEMU, Ubuntu chroot) | `make test-shell` — see [docs/TESTING.md](docs/TESTING.md) |
| Single release file | `make single` — see [docs/RELEASING.md](docs/RELEASING.md) |

Working principles: a feature is only "done" when a real test has proven it; a failing test is first suspected of being wrong, then verified; no real data (messages, customers, secrets) in tests.

## Cluster

Two data nodes + a witness, on a dedicated network (every data node holds the data; the witness is just an etcd member without data, optional, but **without it a two-node cluster tolerates no failure**: losing one node loses the quorum). There is one shared quorum: the majority of etcd's voting members, and Patroni elects **a single** PostgreSQL primary through it; a node cut off from the majority loses the primary role and accepts no writes. Behaviour under real network cuts between machines is not yet demonstrated under real conditions (section "Limites et points non éprouvés", in French); architecture and decisions: [docs/ARCHITECTURE-CLUSTER.md](docs/ARCHITECTURE-CLUSTER.md).

```
# node 1 (the one that already holds the database)
ddibuntu-cluster init --name n1 --ip 10.9.0.1 --net 10.9.0.0/24
# option: a service virtual address that follows the PostgreSQL leader
#   ddibuntu-cluster init ... --vip 192.0.2.10/24 --vip-iface ens192 [--vip-vrid 51]
# on node 1, one bundle per new node (the passphrase is displayed only once)
ddibuntu-cluster bundle --name n3 --ip 10.9.0.3 --role witness     # witness
ddibuntu-cluster bundle --name n2 --ip 10.9.0.2 --role data
# on the new node, after copying the bundle (a data node's local database is replaced)
ddibuntu-cluster join n2.bundle --wipe-local-db
ddibuntu-cluster status          # JSON state
ddibuntu-cluster switchover      # controlled switchover
```

Add the witness first, then the second data node. As soon as two data nodes exist, Kea switches to **HA load-balancing** (configuration added by root; `ddibuntu-cluster status` shows the HA state): DHCP relays must list both real node addresses. BIND becomes **primary/secondary**: root derives the secondary from the replicated configuration, and it receives zones (and the RPZ) by TSIG-signed transfer over the dedicated network. For a single service address, add a **virtual IP** that follows the PostgreSQL leader (Keepalived; see `docs/ARCHITECTURE-CLUSTER.md`). The console's **"Cluster" page** shows the state and allows a controlled switchover; BIND is promoted automatically when Patroni changes leader, and a secondary console node is read-only (use the service address). **Online update**: secondaries first, then switchover, then the former leader (the leader refuses to update until the secondaries are up to date).

## License

Ipnoria is free software under the **GNU AGPL v3 or later** (`AGPL-3.0-or-later`): see [LICENSE](LICENSE). Copyright (C) 2026-2027 Vincent Tisseront. The license and the list of open-source components ([OPEN-SOURCE.md](OPEN-SOURCE.md)) also ship on the appliance and can be read in the console (**System › About**). Because the AGPL covers services reached over a network, a modified version offered to users must give them access to its source.
