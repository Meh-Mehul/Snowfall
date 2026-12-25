Snowfall

This is a lightweight (experimental) user-space* firewall.
It is based on eBPF.

Takes in simple configs and (supposedly) just works!

Can be used for what a firewall is used for, except easier
to set-up.


I built this using ebpf-go and libbpf-dev libraries.
As expected, it is meant to be ran only for linux kernels
supporting ebpf (i tested on 5.15+)


Core Architecture:
The architecture is a classic plane-sepration based, as 
implemented in classical ebpf programs built using 
ebpf-go.

The dataplane consists of generic blockers a packet must
pass through the express data path (XDP).

The blockers are configured by the control plan (snowctl),
which is obviouslt TOTALLY different from kubectl's structure.

The two planes are connected by pinning the data structures used
by the dataplane, so we NEED to mount a pseudo filesystem to make this
work in a stateful manner.


The core logic is simple, we just parse packets up the network
stack, if we meet all the conditions for a rule, we block
otherwise we let the packet pass.

The order of checks is (roughly):
Domain--->Allowlist--->Blocklist--->Port/Protocol---->Rate Limits


Refrences:
I built this by getting inspired from the following blogs (and with claude's help for writing control plane yaml):
https://labs.iximiuz.com/tutorials/ebpf-firewall-ed03d648 (any blog by the GOAT)
https://oneuptime.com/blog/post/2026-01-07-ebpf-dns-monitoring/view (for the DNS parsing part)

