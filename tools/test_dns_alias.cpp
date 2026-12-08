#include "../src/dns_alias.h"
#include <vector>
#include <cassert>
#include <iostream>
static bool blocked(const char* name) {return strcmp(name,"ads.example.com")==0;}
static void name(std::vector<uint8_t>& v,const char* a,const char* b,const char* c){for(auto s:{a,b,c}){v.push_back(strlen(s));v.insert(v.end(),s,s+strlen(s));}v.push_back(0);}
int main(){
 std::vector<uint8_t> p={0,1,0x81,0x80,0,1,0,1,0,0,0,0};
 name(p,"track","example","com");p.insert(p.end(),{0,1,0,1});int q=p.size();
 p.insert(p.end(),{0xc0,0x0c,0,5,0,1,0,0,0,60,0,6,3,'a','d','s',0xc0,18});
 assert(dnsHasBlockedAlias(p.data(),p.size(),q,"track.example.com",blocked));
 assert(!dnsHasBlockedAlias(p.data(),p.size(),q,"other.example.com",blocked));
 for(size_t i=q;i<p.size();i++)assert(!dnsHasBlockedAlias(p.data(),i,q,"track.example.com",blocked));
 auto bad=p;bad[bad.size()-1]=255;assert(!dnsHasBlockedAlias(bad.data(),bad.size(),q,"track.example.com",blocked));
 auto unrelated=p;unrelated[q+1]=18;assert(!dnsHasBlockedAlias(unrelated.data(),unrelated.size(),q,"track.example.com",blocked));
 auto tc=p;tc[2]|=2;assert(!dnsHasBlockedAlias(tc.data(),tc.size(),q,"track.example.com",blocked));
 std::cout<<"CNAME parser checks passed\n";
}
