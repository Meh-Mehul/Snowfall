//go:build ignore
// The Entire Data Plane of Snowfall Firewall
#include<linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define MAX_ENTRIES 65535


// I donot like ipv6, so its not supported
struct ipv4_lpm_key{
  __u32 prefixlen;
  __u8 data[4];
};

// Earlier i had integer value for each type
// of trie, now its a more generic rule
struct rule{
  __u64 hits; // Even better
  // as it helps me to maintain stats
};

// global rule store
struct config{
  __u32 default_drop;     // 1 = drop IPv4 packets that match no rule
};


struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct ipv4_lpm_key);
    __type(value, struct rule);
    __uint(map_flags, BPF_F_NO_PREALLOC); 
    __uint(max_entries, MAX_ENTRIES);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} blocked_ips SEC(".maps");


struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct ipv4_lpm_key);
  __type(value, struct rule);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __uint(max_entries, MAX_ENTRIES);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} allowlist_ips SEC(".maps");

struct ipv4_rate_limit_key{
  __u8 data[4];  
};

struct rate_limit{
  __u32 nspp; // nanoseconds per-packet
  // basically gap between packets
  __u32 burst; // packets allowed back to back, at least 1
};

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct ipv4_lpm_key); // a trie key needs prefixlen
  __type(value, struct rate_limit);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __uint(max_entries, MAX_ENTRIES);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} rate_limited_ips SEC(".maps");



// A placeholder map for storing 
// defaults of the control plane
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, struct config);
  __uint(max_entries, 1);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} config SEC(".maps");


struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, struct ipv4_rate_limit_key);
  __type(value, __u64); // when the source is next on schedule
} last_time SEC(".maps");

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



struct proto_port{
  __u8  proto;  
  __u8  pad;    // always 0, the hash compares every byte of the key
  __u16 port;   // 0 means any ports is blocked
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct proto_port);
  __type(value, struct rule);
  __uint(max_entries, 1024);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} blocked_ports_protocol SEC(".maps");

// taken from :
// https://oneuptime.com/blog/post/2026-01-07-ebpf-dns-monitoring/view#understanding-dns-and-ebpf-integration
#define DNS_NAME_MAX 64

struct dns_hdr{
  __be16 id;
  __be16 flags;
  __be16 qdcount; // questions
  __be16 ancount; // answers
  __be16 nscount;
  __be16 arcount;
} __attribute__((packed));

// The name as it is in the packet (7example3com), but reversed and in
// lowercase, so that a rule for example.com is a prefix of www.example.com
struct dns_key{
  __u32 prefixlen;
  __u8 name[DNS_NAME_MAX];
};

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct dns_key);
  __type(value, struct rule);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __uint(max_entries, MAX_ENTRIES);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} blocked_domains SEC(".maps");

static __always_inline int block_dns(struct iphdr* ip, void* data_end){
  if(ip->protocol != IPPROTO_UDP || ip->ihl != 5 || (ip->frag_off & bpf_htons(0x1FFF))){
    return 0;
  }
  struct udphdr* udp = (void*)(ip+1);
  struct dns_hdr* dns = (void*)(udp+1);

  // Since DNS Runs on Port 53
  if((void*)(dns+1) > data_end || udp->source != bpf_htons(53)){
    return 0;
  }
  if(!(dns->flags & bpf_htons(0x8000)) || dns->qdcount != bpf_htons(1)){
    return 0; // not a reply, or not exactly one question
  }
  // Taken from the blog
  // the question's name ends with a 0 byte
  __u8* name = (void*)(dns+1);
  __u32 len = 0;
  for(; len < DNS_NAME_MAX; len++){
    if((void*)(name+len+1) > data_end){
      return 0;
    }
    if(name[len] == 0){
      break;
    }
  }
  if(len == 0 || len == DNS_NAME_MAX){
    return 0;
  }

  struct dns_key key = {.prefixlen = len*8};
  // Building the name
  for(__u32 i = 0; i < DNS_NAME_MAX && i < len; i++){
    __u8* c = name + ((len-1-i) & (DNS_NAME_MAX-1));
    if((void*)(c+1) > data_end){
      return 0;
    }
    // All lower case
    key.name[i] = (*c >= 'A' && *c <= 'Z') ? *c + 32 : *c;
  }
  struct rule* blocked = bpf_map_lookup_elem(&blocked_domains, &key);
  if(!blocked){
    return 0;
  }
  __sync_fetch_and_add(&blocked->hits, 1);
  // Sets the flag to NXDOMAIN which is 3
  dns->flags = (dns->flags & bpf_htons(0xFDF0)) | bpf_htons(3);
  dns->ancount = 0;
  dns->nscount = 0;
  dns->arcount = 0;
  udp->check = 0; 
  return 1;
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
  // before the allowlist, as the DNS server itself may be allowlisted
  if(block_dns(ip, data_end)){
    return verdict(V_DNS_BLOCKED, XDP_PASS);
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


  // Port/Protocol Blocking
  struct proto_port pp = {.proto = ip->protocol};
  struct rule* hit = bpf_map_lookup_elem(&blocked_ports_protocol, &pp);

  // later fragments carry no TCP/UDP header, so no port to read
  int first = !(ip->frag_off & bpf_htons(0x1FFF));
  if(!hit && first && (pp.proto == IPPROTO_TCP || pp.proto == IPPROTO_UDP)){
    __be16* ports = (void*)ip + ip->ihl * 4;        // [0] source, [1] destination
    if(ip->ihl >= 5 && (void*)(ports+2) <= data_end){
      pp.port = bpf_ntohs(ports[1]);
      hit = bpf_map_lookup_elem(&blocked_ports_protocol, &pp);
    }
  }
  if(hit){
    __sync_fetch_and_add(&hit->hits, 1);
    return verdict(V_DROP_PORT, XDP_DROP);
  }

  // The rate-limiting section
  struct ipv4_rate_limit_key ipv4_rl_key = {};
  __builtin_memcpy(&ipv4_rl_key.data,&ip->saddr,4);
  __u64 now = bpf_ktime_get_ns();
  struct rate_limit* rt = bpf_map_lookup_elem(&rate_limited_ips, &key);
  if(rt){
    __u64 *last = bpf_map_lookup_elem(&last_time, &ipv4_rl_key);
    __u64 next = last ? *last : 0;
    if(next < now){
      next = now; // was quiet, so the full burst is available
    }
    // each accepted packet moves next one gap ahead of now
    if(next - now > (__u64)rt->nspp * (rt->burst - 1)){
      return verdict(V_DROP_RATE_LIMIT, XDP_DROP);
    }
    next += rt->nspp;
    if(last){
      *last = next;
    }
    else{
      // First encounter of this ip packet
      bpf_map_update_elem(&last_time, &ipv4_rl_key, &next, BPF_ANY);
    }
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
