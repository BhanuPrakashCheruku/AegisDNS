#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
// Bounded decoding of compressed DNS names. No allocation, no unbounded pointer walks.
static bool dnsReadName(const uint8_t* p, int n, int& off, char* out) {
  int pos=off, written=0, hops=0; bool jumped=false;
  while(pos<n && pos>=0 && ++hops<=128) {
    unsigned l=p[pos++];
    if(!l) { if(!jumped) off=pos; out[written]=0; return true; }
    if((l&192)==192) { if(pos>=n) return false; int target=((l&63)<<8)|p[pos++]; if(target>=pos-2) return false; if(!jumped) off=pos; jumped=true; pos=target; continue; }
    if(l>63 || pos+(int)l>n || written+(int)l+(written?1:0)>253) return false;
    if(written) out[written++]='.';
    for(unsigned i=0;i<l;++i) { unsigned c=p[pos++]; if(c<33 || c>126 || c=='.') return false; out[written++]=(c>='A'&&c<='Z')?c+32:c; }
  }
  return false;
}
static void dnsNormalizeName(char* s) { size_t n=strlen(s); if(n>4 && strncmp(s,"www.",4)==0) memmove(s,s+4,n-3); }
static bool dnsHasBlockedAlias(const uint8_t* p,int n,int qend,const char* query,bool (*blocked)(const char*)) {
  if(n<12 || qend<12 || qend>n || (p[2]&2) || (p[3]&15)) return false;
  unsigned count=(p[6]<<8)|p[7]; if(count>128) return false;
  char current[256],owner[256],target[256]; size_t qlen=strlen(query); if(qlen>=sizeof(current)) return false; memcpy(current,query,qlen+1);
  // Follow only CNAMEs in the actual question's chain, not unrelated records.
  for(int depth=0;depth<12;++depth) {
    int off=qend; bool found=false;
    for(unsigned i=0;i<count;++i) {
      if(!dnsReadName(p,n,off,owner)||off+10>n) return false;
      unsigned type=(p[off]<<8)|p[off+1], klass=(p[off+2]<<8)|p[off+3], len=(p[off+8]<<8)|p[off+9]; off+=10;
      if(len>(unsigned)(n-off)) return false;
      dnsNormalizeName(owner);
      if(type==5 && klass==1 && strcmp(owner,current)==0) {
        int end=off; if(!dnsReadName(p,n,end,target)||end!=off+(int)len) return false;
        dnsNormalizeName(target); if(blocked(target)) return true;
        if(strcmp(current,target)==0) return false;
        strcpy(current,target); found=true; break;
      }
      off+=len;
    }
    if(!found) return false;
  }
  return false;
}
