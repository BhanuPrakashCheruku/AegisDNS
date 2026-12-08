#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "dns_alias.h"
// Conservative positive-response cache: ordinary IN A/AAAA queries only, no EDNS,
// no negative, truncated, signed, alias, authority or additional records.
// Exact wire question and flags (except transaction ID) prevent cross-query reuse.
static uint16_t dc16(const uint8_t* p) { return (uint16_t(p[0])<<8)|p[1]; }
static uint32_t dc32(const uint8_t* p) { return (uint32_t(p[0])<<24)|(uint32_t(p[1])<<16)|(uint32_t(p[2])<<8)|p[3]; }
static void dcPut32(uint8_t* p,uint32_t v) { p[0]=v>>24;p[1]=v>>16;p[2]=v>>8;p[3]=v; }
static bool dcEligible(const uint8_t* q,int n,int end) {
  if(n<17 || n>272 || end!=n || q[2]!=1 || q[3]!=0 || dc16(q+4)!=1 || dc16(q+6)||dc16(q+8)||dc16(q+10)) return false;
  int o=12; char name[256];
  return dnsReadName(q,n,o,name)&&o+4==n&&(dc16(q+o)==1||dc16(q+o)==28)&&dc16(q+o+2)==1;
}
// Validate all answer records, and optionally age their TTLs in a copied response.
static bool dcScan(uint8_t* p,int n,const uint8_t* q,int qn,uint32_t age,uint32_t& minTtl,bool adjust) {
  if(n<qn || n>512 || p[2]!=0x81 || p[3]!=0x80 || dc16(p+4)!=1 || dc16(p+8)||dc16(p+10) || !dc16(p+6) || dc16(p+6)>32 || memcmp(p+12,q+12,qn-12)) return false;
  char name[256], owner[256]; int x=12;
  if(!dnsReadName(q,qn,x,name)||x+4!=qn) return false;
  const uint16_t qt=dc16(q+x); int o=qn; minTtl=300;
  for(unsigned i=0;i<dc16(p+6);++i) {
    if(!dnsReadName(p,n,o,owner)||strcmp(owner,name)||o+10>n) return false;
    uint16_t t=dc16(p+o), cls=dc16(p+o+2), rd=dc16(p+o+8); uint32_t ttl=dc32(p+o+4);
    if(t!=qt||cls!=1||rd!=(qt==1?4:16)||rd>n-o-10||!ttl||ttl>0x7fffffffU||age>=ttl) return false;
    if(ttl<minTtl) minTtl=ttl;
    if(adjust) dcPut32(p+o+4,ttl-age);
    o+=10+rd;
  }
  return o==n;
}
template<unsigned Slots> class DnsResponseCache {
  struct Entry { uint32_t at, lifetime; uint16_t qn,rn; uint8_t q[272],r[512]; } entries[Slots]{};
  unsigned next=0;
public:
  void clear(){for(auto& e:entries)e.qn=0;next=0;}
  unsigned count(uint32_t now) const {unsigned c=0;for(const auto& e:entries)if(e.qn&&uint32_t(now-e.at)<e.lifetime*1000U)++c;return c;}
  int get(const uint8_t* q,int n,uint32_t now,uint8_t* out){
    for(auto& e:entries){
      if(!e.qn)continue;
      uint32_t elapsed=now-e.at;
      if(elapsed>=e.lifetime*1000U){e.qn=0;continue;}
      if(e.qn!=n||memcmp(e.q+2,q+2,n-2))continue;
      memcpy(out,e.r,e.rn);uint32_t ttl;
      if(!dcScan(out,e.rn,q,n,elapsed/1000,ttl,true)){e.qn=0;return 0;}
      out[0]=q[0];out[1]=q[1];return e.rn;
    }return 0;
  }
  bool put(const uint8_t* q,int n,int end,uint8_t* r,int rn,uint32_t now){
    uint32_t ttl;
    if(!dcEligible(q,n,end)||!dcScan(r,rn,q,n,0,ttl,false))return false;
    auto& e=entries[next];next=(next+1)%Slots;
    e.at=now;e.lifetime=ttl;e.qn=n;e.rn=rn;memcpy(e.q,q,n);memcpy(e.r,r,rn);return true;
  }
};
