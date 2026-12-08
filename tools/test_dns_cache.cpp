#include "../src/dns_cache.h"
#include <cassert>
#include <vector>
#include <iostream>
int main(){
  std::vector<uint8_t> q={0,1,1,0,0,1,0,0,0,0,0,0,1,'a',3,'c','o','m',0,0,1,0,1};
  auto r=q;r[2]=0x81;r[3]=0x80;r[7]=1;
  r.insert(r.end(),{0xc0,12,0,1,0,1,0,0,0,30,0,4,1,2,3,4});
  DnsResponseCache<2> c;uint8_t out[512];int n=q.size(),rn=r.size();
  assert(dcEligible(q.data(),n,n));assert(c.put(q.data(),n,n,r.data(),rn,1000));
  q[1]=99;assert(c.get(q.data(),n,3500,out)==rn);assert(out[1]==99);assert(dc32(out+n+6)==28);
  assert(dc32(r.data()+n+6)==30);assert(c.count(31000)==0);assert(!c.get(q.data(),n,31000,out));
  assert(c.put(q.data(),n,n,r.data(),rn,100));auto other=q;other[13]='b';assert(!c.get(other.data(),n,200,out));
  other=q;other[n-3]=28;assert(!c.get(other.data(),n,200,out));
  c.clear();assert(!c.get(q.data(),n,200,out));
  auto bad=r;bad[n+9]=0;assert(!c.put(q.data(),n,n,bad.data(),rn,100));
  bad=r;bad[2]|=2;assert(!c.put(q.data(),n,n,bad.data(),rn,100));
  bad=r;bad[3]|=3;assert(!c.put(q.data(),n,n,bad.data(),rn,100));
  bad=r;bad[n+3]=5;assert(!c.put(q.data(),n,n,bad.data(),rn,100));
  for(int i=0;i<rn;i++)assert(!c.put(q.data(),n,n,r.data(),i,100));
  other=q;other[11]=1;assert(!dcEligible(other.data(),n,n));
  auto q6=q;q6[n-3]=28;auto r6=q6;r6[2]=0x81;r6[3]=0x80;r6[7]=1;r6.insert(r6.end(),{0xc0,12,0,28,0,1,0,0,0,60,0,16});r6.resize(r6.size()+16,1);
  assert(c.put(q6.data(),n,n,r6.data(),r6.size(),100));assert(c.get(q6.data(),n,1100,out)==(int)r6.size());assert(dc32(out+n+6)==59);
  c.clear();assert(c.put(q.data(),n,n,r.data(),rn,0xffffff00U));assert(c.get(q.data(),n,744,out)==rn);assert(dc32(out+n+6)==29);
  std::cout<<"DNS cache checks passed (TTL, expiry, IDs, A/AAAA, bypass, invalid packets, wrap)\n";
}
