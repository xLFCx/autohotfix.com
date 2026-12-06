# Network and firewall

How to place the appliance on your network, and how to firewall it and the hosts it manages so
that each side can reach only what it needs. The examples use Proxmox VE's built-in firewall;
the same rules work in any firewall.

Addresses below are documentation examples. Replace them with yours:

| Example | Stands for |
|---|---|
| `192.0.2.10` | the appliance |
| `198.51.100.0/24` | the workstations your admins open the board from |
| `203.0.113.0/24` | the servers autohotfix manages (VMs and LXC containers) |
| `192.0.2.5` | a Proxmox VE node (its API, port 8006) |

## The shape to aim for

- The appliance sits on a management network (its own VLAN or subnet), not on the same flat
  network as everything else.
- Admins reach the board from their own subnet, on HTTPS only.
- The appliance reaches each managed host on SSH (port 22) and each hypervisor on its API. Nothing
  else on your network can reach the hosts' SSH.
- The hosts never connect to the appliance. They download packages themselves, from the public
  registries and their apt mirrors.

```
admins 198.51.100.0/24 --HTTPS 443--> appliance 192.0.2.10 --SSH 22--> hosts 203.0.113.0/24
                                                        \--HTTPS 8006--> Proxmox API 192.0.2.5
hosts --HTTPS--> pypi.org, files.pythonhosted.org, registry.npmjs.org, your apt mirrors
```

## The appliance

The appliance has no SSH server and no shell: its only way in is the board. Its board listens
on port 443; port 80 only redirects to 443. Everything else it does is outbound.

### Inbound

| From | Port | Why |
|---|---|---|
| admin workstations | TCP 443 | the board |
| admin workstations | TCP 80 | optional: redirects to 443 |

Allow nothing else. The VM console (on your hypervisor) is the only other screen; it needs no
network rule.

### Outbound

| To | Port | Why |
|---|---|---|
| each managed host | TCP 22 | SSH: inventory, runs, sampling |
| each hypervisor you add | its API port (Proxmox: TCP 8006) | snapshots and backups before risky work |
| `pypi.org`, `registry.npmjs.org` | TCP 443 | which versions exist and when they were released |
| `api.osv.dev` (or your mirror) | TCP 443 | known vulnerabilities; can be turned off |
| `dl-cdn.alpinelinux.org` | TCP 80 | the appliance's own nightly OS patch (signed packages) |
| `pool.ntp.org` | UDP 123 | the clock |
| your DNS servers | UDP and TCP 53 | names |
| your DHCP server | UDP 67 | its address, unless you set a static one |
| each alert channel you configure | its port (ntfy or webhook: 443; email: the SMTP port you set) | alerts |

A firewall that filters by address cannot follow the registries and the Alpine mirror: they sit
behind CDNs whose addresses change. The practical rule is: allow TCP 443 and 80 out to the
internet, and drop the appliance's traffic to every private range except the hosts, the
hypervisors, DNS and your alert servers. If you need the internet side narrowed by name, put a
filtering proxy or DNS-based egress filter in front of it.

## The managed hosts (VMs and LXC containers)

### Inbound

| From | Port | Why |
|---|---|---|
| the appliance | TCP 22 | SSH |
| your own admin access, if any (a jump host) | TCP 22 | your own logins |

Drop SSH from everywhere else. The services the host runs keep their own rules (your web ports
and so on); autohotfix adds none.

The key autohotfix installs is already tied to the appliance's address: its line in
`authorized_keys` starts with `from="<the appliance's address as the host sees it>",restrict`
(see [Onboarding](reference/onboarding.md)). That stops the key working from any other address,
but it does not stop other machines from reaching sshd. The firewall rule does that.

### Outbound

The hosts install packages themselves: pip downloads from `pypi.org` and
`files.pythonhosted.org`, npm from `registry.npmjs.org`, apt from the mirrors in the host's own
sources. Each needs TCP 443 (apt also TCP 80 when its mirrors are `http://`; apt checks every
package's signature either way). If a host cannot reach them, its updates fail before anything
is installed and say why.

### Why the firewall belongs outside the container

Rules inside a guest (nftables in an LXC container, for example) can be changed by root in that
guest, and autohotfix logs in as root or a sudo user. Rules on the hypervisor or a network
firewall cannot. For LXC containers in particular, put the rules on the Proxmox side, where the
container cannot change them.

## Proxmox VE examples

Proxmox VE's firewall works at three levels: the datacenter (cluster), the node, and each VM or
container. A guest's rules apply only when the firewall is on at the datacenter level, on the
guest, and on the guest's network device.

1. **Datacenter.** In `/etc/pve/firewall/cluster.fw` (or Datacenter → Firewall → Options), set
   `enable: 1`. Keep the default input policy for the nodes until you have checked that your own
   access to port 8006 and SSH on the nodes is allowed (Proxmox allows it from the node's local
   network by default).

   The nodes must also accept the appliance on the API port. By default a node allows 8006 (and
   SSH) only from its `management` IP set, which is its own local network. If the appliance sits
   on a separate management VLAN, as recommended above, add its address to the datacenter
   `management` IP set, or add a datacenter rule
   `IN ACCEPT -source +ahf-appliance -p tcp -dport 8006`. Without it, the snapshot or backup
   taken before a risky change fails, and that change does not go ahead.
2. **IP sets**, so the rules read as names. Datacenter → Firewall → IPSet, or in `cluster.fw`:

   ```
   [IPSET ahf-appliance]
   192.0.2.10

   [IPSET ahf-admins]
   198.51.100.0/24

   [IPSET ahf-hosts]
   203.0.113.0/24
   ```

   Add one more set, `ahf-private`, holding the three private address ranges of RFC 1918 (the
   `/8`, the `/12` and the `/16` block). The appliance's rules below use it to keep it off the
   rest of your network.

3. **Each managed host** (a VM or an LXC container), in `/etc/pve/firewall/<id>.fw`:

   ```
   [OPTIONS]
   enable: 1
   policy_in: DROP
   policy_out: ACCEPT
   # only when the guest gets its address by DHCP:
   dhcp: 1

   [RULES]
   IN SSH(ACCEPT) -source +ahf-appliance
   # your service ports here, for example:
   # IN HTTPS(ACCEPT)
   ```

   Then turn on the firewall on its network device. For a container, add `firewall=1` to its
   `net0` (in the GUI: the container's Network → edit → Firewall). `pct set` replaces the whole
   `net0` value, so copy the current one from `pct config <id>` and add `,firewall=1` to it:

   ```sh
   pct config 142 | grep ^net0
   pct set 142 --net0 name=eth0,bridge=vmbr0,ip=203.0.113.11/24,gw=203.0.113.1,firewall=1
   ```

   For a VM: `qm set <id> --net0 virtio=<its MAC>,bridge=vmbr0,firewall=1` (again with its
   current values).

4. **The appliance VM**, in `/etc/pve/firewall/<appliance id>.fw`:

   ```
   [OPTIONS]
   enable: 1
   policy_in: DROP
   policy_out: DROP
   # only without a static address: lets the DHCP exchange through both ways
   dhcp: 1

   [RULES]
   IN HTTPS(ACCEPT) -source +ahf-admins
   IN HTTP(ACCEPT) -source +ahf-admins
   OUT SSH(ACCEPT) -dest +ahf-hosts
   OUT ACCEPT -dest 192.0.2.5 -p tcp -dport 8006
   OUT DNS(ACCEPT)
   OUT NTP(ACCEPT)
   # the internet: registries, OSV, the Alpine mirror, alert channels
   OUT DROP -dest +ahf-private
   OUT HTTPS(ACCEPT)
   OUT HTTP(ACCEPT)
   ```

   Rules are read top to bottom and the first match wins, so the private-range drops must come
   after the rules that allow your hosts, hypervisor and DNS, and before the general
   HTTPS/HTTP rules. If your hosts, DNS server or alert server sit in one of those ranges, as
   they usually do, their allow rules above already let them through. Add an allow rule for an
   alert server inside a private range (for example an internal SMTP relay) above the drops.

## Check it

- From an admin workstation, the board opens at `https://<appliance>/`.
- On the board, Setup → Discover finds the hosts' SSH, and a run reaches every host.
- On the board, adding the hypervisor on Setup gets past "Read certificate" and, on Add, the
  token check and the storage list, so the API is reachable for snapshots and backups.
- From any other machine, SSH to a managed host is refused or times out:
  `nc -vz -w 3 203.0.113.11 22`.
- On a host, `apt-get update` and a `pip download` of any small package work, so updates can be
  installed.
- The board's About page lists the outbound destinations it uses (registries, OSV, alert
  channels), so you can compare them with your rules.
