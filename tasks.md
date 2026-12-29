# CKNE Prerequisite 01 — IP Addressing and Routing

Hands-on tasks and reference commands for Prerequisite 01 of the CKNE course.

**Covers prerequisites for:** Lab 01 CNI (IPAM/CIDR), Lab 03 Advanced traffic management (non-overlapping CIDRs), and Lab 04 Security (egress source IP).

Understanding CIDR, subnets, and routing tables is the foundation for
all Kubernetes networking. Pod CIDRs, service CIDRs, egress gateway policies,
and ClusterMesh all depend on correct IP address planning.

---

## Setup

```bash
docker run -d --rm --privileged --name iprouting \
  nicolaka/netshoot:latest sleep infinity
docker exec -it iprouting bash
```

`--cap-add NET_ADMIN` permits interface, address, and route configuration changes;
`--cap-add NET_RAW` permits raw sockets such as ICMP ping. `--privileged` grants
`CAP_SYS_ADMIN`, so Task 4 can mount a named network namespace under `/run/netns`;
it also includes the network capabilities. Everything below runs inside that shell;
`--rm` removes the disposable container when it stops.

---

## Task 1 – CIDR Notation and Subnet Math

**No tools needed — work these out by hand, then verify with `ipcalc`:**

```bash
# Netshoot ships BusyBox ipcalc, which lacks --overlaps; install the full package.
apk add --no-cache ipcalc

ipcalc 10.244.0.0/16
ipcalc 10.244.1.0/24
ipcalc 192.168.100.0/24
ipcalc 10.0.0.0/8
```

**Know by heart:**
| Prefix | Addresses | Typical use |
|--------|-----------|-------------|
| `/32`  | 1         | host route, loopback alias |
| `/31`  | 2         | point-to-point links |
| `/30`  | 4 (2 usable) | router links |
| `/29`  | 8 (6 usable) | small subnets |
| `/28`  | 16        | small pod ranges |
| `/24`  | 256 (254 usable) | node pod CIDR in k8s |
| `/16`  | 65536     | cluster pod CIDR |
| `/8`   | 16M       | RFC1918 range |

**Why subtract 2?** Usable hosts are `2^(32 - prefix) - 2`: the first address identifies
the network itself and the last is the broadcast address, so neither can be assigned to a
normal host interface. `/31` point-to-point links and `/32` host routes are special cases.

**Exercise:** The kind cluster in lab01 uses `podSubnet: 10.244.0.0/16` with 3 nodes.
Each node gets a `/24`. How many pods can each node support?
Which `/24` blocks would nodes get? (e.g., `10.244.0.0/24`, `10.244.1.0/24`, `10.244.2.0/24`)

---

## Task 2 – RFC 1918 Private Address Space

```bash
# These ranges are routable inside your network only, never on the internet
# 10.0.0.0/8       (16M addresses)
# 172.16.0.0/12    (1M addresses)
# 192.168.0.0/16   (65K addresses)

# Verify you understand overlap — this is critical for ClusterMesh
# lab03-c1 uses:  pod 10.10.0.0/16, svc 10.100.0.0/16
# lab03-c2 uses:  pod 10.20.0.0/16, svc 10.200.0.0/16
# They do NOT overlap — required for ClusterMesh to route cross-cluster

ipcalc 10.10.0.0/16
ipcalc 10.20.0.0/16
# Disjoint ranges: exit status 1, prints "The networks do not overlap"
ipcalc 10.10.0.0/16 --overlaps=10.20.0.0/16
# Nested ranges: exit status 0, prints "The networks overlap"
ipcalc 10.244.0.0/16 --overlaps=10.244.1.0/24
```

**Why this matters:** If two clusters' pod CIDRs overlap, ClusterMesh cannot route
between them. A per-node `/24` inside its own cluster `/16` is expected; two clusters
using the same `/16` is a conflict. Always plan non-overlapping CIDRs.

---

## Task 3 – Longest Prefix Match (LPM)

The kernel always uses the **most specific** (longest prefix) matching route.

```bash
# Add some routes to understand LPM
ip route add 10.0.0.0/8 via 172.17.0.1 dev eth0 2>/dev/null || true
ip route add 10.244.0.0/16 via 172.17.0.1 dev eth0 2>/dev/null || true
ip route add 10.244.1.5/32 via 172.17.0.1 dev eth0 2>/dev/null || true

# Which route wins for each destination?
ip route get 10.244.1.5    # should use /32
ip route get 10.244.2.10   # should use /16
ip route get 10.1.2.3      # should use /8

ip route del 10.0.0.0/8 2>/dev/null || true
ip route del 10.244.0.0/16 2>/dev/null || true
ip route del 10.244.1.5/32 2>/dev/null || true
```

**Exercise:** In a Kubernetes cluster, a pod at `10.244.1.5` is on the same node.
Cilium adds a `/32` host route pointing to the pod's veth interface.
Why is this more specific than the node's `/24` route?

---

## Task 4 – Network Namespaces and Their Route Tables

Kubernetes Pods each live in their own network namespace, with their own interfaces,
routing table, and netfilter rules. The full two-namespace veth build with loopback,
addresses, and ping is Prerequisite 00b Task 3.
Here we inspect only the routing side of a fresh namespace:

```bash
ip netns add pod-route
ip netns exec pod-route ip route show             # empty: no interfaces or routes yet
ip netns exec pod-route ip route get 10.244.1.5   # network unreachable
ip netns del pod-route
```

A brand-new namespace has an empty route table. Once a CNI attaches `eth0` and assigns an
address, the namespace gets a connected route and a default route via the node gateway.
On the host side, Cilium adds a `/32` route to the Pod's veth; that `/32` beats the node's
`/24` by longest-prefix match.

```text
ASCII route view:
  fresh pod-route namespace: (empty main table)
  after CNI configures eth0:
    default via node gateway
    connected Pod subnet
  host route table:
    10.244.1.5/32 dev veth...    CNI host route, beats node /24
```

---

## Task 5 – Source IP and NAT on Egress

```bash
# See your current source IP when connecting to the internet.
# The video shows only the first digits; everything else is redacted.
curl -s https://ifconfig.me | awk -F. '{printf "%s.<REDACTED>\n", $1}'
```

When a Pod makes an outbound connection, which source IP does the remote server see?
Without an egress gateway, it sees a node IP because the node rewrites the Pod source
address with SNAT/MASQUERADE. The full namespace NAT lab is
Prerequisite 00b Task 4; the iptables tables,
chains, and kube-proxy rules are in Prerequisite 02 Task 6.

**Why egress gateways matter:**
- Without: pod outbound traffic comes from random node IPs (changes on reschedule)
- With `CiliumEgressGatewayPolicy`: all namespace traffic exits from one stable IP
- Required when external firewalls have IP-based allowlists

---

## Task 6 – TCP/IP Connection States

This task observes the TCP state machine with a local listener and client. Start the
listener in the background, inspect the `LISTEN` socket, connect a client, inspect both
`ESTABLISHED` endpoints, then close the sockets and inspect `TIME_WAIT`.

```bash
# 1. Start a listener in the background
nc -l -p 8080 &
NC_PID=$!

# 2. Wait briefly, then inspect LISTEN
sleep 1
ss -tnl | grep 8080

# 3. Start a client and keep the pipe open briefly
(sleep 20 | nc 127.0.0.1 8080) &
sleep 1

# 4. Both endpoints should be ESTABLISHED
ss -tn | grep 8080

# 5. Close the test sockets, then inspect TIME_WAIT
kill $NC_PID 2>/dev/null || true
pkill nc 2>/dev/null || true
sleep 1
ss -tan state time-wait
```

`ss` is the modern replacement for `netstat`. TCP states you must know:

- `LISTEN`: server waiting for connections
- `SYN_SENT`: client sent SYN, waiting for SYN-ACK
- `ESTABLISHED`: three-way handshake complete; data flows
- `TIME_WAIT`: connection closed, waiting for delayed packets (2*MSL)
- `CLOSE_WAIT`: remote end closed, local still open

```text
ASCII TCP handshake:
  client --SYN--> server      LISTEN -> SYN-RECEIVED
  client <-SYN-ACK- server    SYN_SENT
  client --ACK--> server      ESTABLISHED
  close: FIN/ACK              TIME_WAIT / CLOSE_WAIT
```

**Kubernetes relevance:**
- `TIME_WAIT` accumulation can exhaust local ports under high connection churn
- kube-proxy creates DNAT entries before the 3-way handshake
- Cilium can rewrite the destination in the kernel at the socket layer, so the
  application connects directly to the selected backend without iptables DNAT chains

---

## Cleanup

Task 3 already deleted the three test routes, and Task 4 deleted the `pod-route`
network namespace. Stop the disposable container to remove everything inside it:

```bash
exit
docker stop iprouting       # --rm removes the container and everything inside it
```

---

## Summary: CIDR/Routing → CKNE Lab Mapping

| Concept | Used in Labs |
|---------|-------------|
| Pod CIDR `/24` per node | lab01 (IPAM), lab02 (kube-proxy rules) |
| Non-overlapping CIDRs | lab03 (ClusterMesh) |
| Host routes `/32` per pod | lab01 (Cilium routing), lab04 |
| NAT / MASQUERADE | lab02 (ClusterIP), lab03 (egress gateway) |
| Namespace route tables | lab01 (pod isolation); full veth build in Prerequisite 00b |
| `ss` / `netstat` connection state | lab02 (debugging), lab05 (metrics) |

**Next:** Prerequisite 02 – iptables

## Related CKNE labs

Apply these routing models in Lab 00, Lab 01, Lab 03, and Lab 04. The Cilium-specific route evidence continues in Prerequisite 11 – Cilium.

<!-- advanced:start -->
## Related advanced videos

- Advanced 01: netlink: sendmsg() and recvmsg() between ip and the kernel (RTM_NEWLINK, RTM_GETROUTE)
- Advanced 03: /proc and sysctl: reading and writing kernel state
- Advanced 10: The LC-trie (fib_trie): how the routing table is stored
- Advanced 12: The neighbour table (ARP and ND)
- Advanced 19: Longest-prefix match: route selection and policy routing
- Advanced 25: CIDR arithmetic: subnetting and aggregation
<!-- advanced:end -->
