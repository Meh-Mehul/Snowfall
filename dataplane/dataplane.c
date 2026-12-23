//go:build ignore
// The Entire Data Plane of Snowfall Firewall
#include<linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>


// I donot like ipv6, so its not supported
struct ipv4_lpm_key{
  __u32 prefixlen;
  __u8 data[4];
};

// Earlier i had integer value for each type
// of trie, now its a more generic rule
struct rule{
  __u64 hits; // packets Even better
  // as it helps me to maintain stats
};

// A more generic thing than finegraining
// based on off separate allow and block lists
struct config{
  __u32 default_drop;     // 1 = drop IPv4 packets that match no rule
  __u32 event_sample;     
  __u32 rate_limit_pps;   // for rate limiting
  __u32 rate_limit_burst; 
};


struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct ipv4_lpm_key);
    __type(value, struct rule);
    __uint(map_flags, BPF_F_NO_PREALLOC); 
    __uint(max_entries, 65535);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} blocked_ips SEC(".maps");



struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct ipv4_lpm_key);
  __type(value, struct rule);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __uint(max_entries, 65535);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} allowlist_ips SEC(".maps");



// A placeholder map for storing 
// defaults of the control plane
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, struct config);
  __uint(max_entries, 1);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} config SEC(".maps");


enum verdict {
  V_PASS,            // IPv4, matched no rule
  V_PASS_NOT_IPV4,   // ARP, IPv6, truncated headers
  V_ALLOWLIST,
  V_DROP_BLOCKLIST,
  V_DROP_DEFAULT,    // matched no rule, default_drop is on
  V_DROP_PORT,       // for port based dropping
  V_DROP_RATE_LIMIT, // for rate limited dropping
  V_DNS_BLOCKED,     // for DNS blocking
  V_MAX
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, V_MAX);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} stats SEC(".maps");

// counts the verdict, then returns the XDP action
static __always_inline int verdict(__u32 v, int action){
  __u64* count = bpf_map_lookup_elem(&stats, &v);
  if(count){
    (*count)++;
  }
  return action;
}


SEC("xdp")
int xdp_prog(struct xdp_md *ctx){
  void* data = (void*)(long)ctx->data;
  void* data_end = (void*)(long)ctx->data_end;

  struct ethhdr* eth = data;
  if((void*)(eth+1)>data_end){
    return verdict(V_PASS_NOT_IPV4, XDP_PASS);
  }
  if(eth->h_proto != bpf_htons(ETH_P_IP)){
    return verdict(V_PASS_NOT_IPV4, XDP_PASS);
  }
  // only IP protocols left!
  struct iphdr* ip = (void*)(eth+1);
  if((void*)(ip+1)>data_end){
    return verdict(V_PASS_NOT_IPV4, XDP_PASS);
  }
  // no need for earlier ntohl 
  // as it was messing up the 
  // LPM for lower byte orders.
  struct ipv4_lpm_key key = {.prefixlen = 32};
  __builtin_memcpy(key.data, &ip->saddr, 4); // copies
  // in same byte order
  // Allowlist so that segments of ip mask can be allowed
  // even when super-segement is blocked
  struct rule* allowed = bpf_map_lookup_elem(&allowlist_ips, &key);
  if(allowed){
    __sync_fetch_and_add(&allowed->hits, 1);
    return verdict(V_ALLOWLIST, XDP_PASS);
  }
  struct rule* blocked = bpf_map_lookup_elem(&blocked_ips, &key);
  if(blocked){
    __sync_fetch_and_add(&blocked->hits, 1);
    return verdict(V_DROP_BLOCKLIST, XDP_DROP);
  }



  // below here, the IP does not match any rule
  __u32 zero = 0;
  struct config* cfg = bpf_map_lookup_elem(&config, &zero);
  if(cfg && cfg->default_drop){
    return verdict(V_DROP_DEFAULT, XDP_DROP);
  }
  return verdict(V_PASS, XDP_PASS);
}

char __license[] SEC("license") = "Dual MIT/GPL";
