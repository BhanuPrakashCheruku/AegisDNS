// C3 AdBlock — DNS sinkhole + web dashboard for the ESP32-C3 (no PSRAM).
// Blocklist = sorted 40-bit FNV-1a hashes in flash, binary-searched.
// Dashboard at http://c3adblock.local : per-client stats, system info,
// ban clients, add custom block domains. All control state persisted to flash.

#include <Arduino.h>
#include <WiFiUdp.h>
#include <LittleFS.h>
#include <WiFiClientSecure.h>  // https fetch
#include <ArduinoOTA.h>        // network firmware flashing (pio run over wifi)
#include <DNSServer.h>         // captive-portal catch-all DNS
#if defined(ESP8266)
  #include <ESP8266WiFi.h>         // the ESP8266 core has no WiFi.h
  #include <ESP8266WebServer.h>    // the ESP8266 core has no WebServer.h
  #include <ESP8266HTTPClient.h>   // the ESP8266 core has no HTTPClient.h
  #include <ESP8266mDNS.h>
  #include <Updater.h>             // firmware OTA (the ESP8266 core ships Updater.h, not Update.h)
  #include "prefs_shim.h"          // EEPROM-backed stand-in for the NVS "Preferences" API
  typedef ESP8266WebServer WebServer;   // the ESP8266 class carries a different name
  #define UPDATE_SIZE_UNKNOWN ((size_t)0xFFFFFFFF)   // the ESP8266 Updater.h doesn't define it
#else
  #include <WiFi.h>
  #include <WebServer.h>
  #include <HTTPClient.h>        // remote blocklist fetch
  #include <ESPmDNS.h>
  #include <Update.h>           // firmware OTA
  #include <Preferences.h>      // NVS store for provisioned WiFi creds
  #include "lwip/etharp.h"
  #include "lwip/netif.h"
#endif
#include "dns_cache.h"
#include "secrets.h"   // WIFI_SSID / WIFI_PASS — used only as a FALLBACK if no creds
                       // have been provisioned via the captive portal (copy secrets.example.h)

// ---- config ----
#ifndef UPSTREAM_IP
#define UPSTREAM_IP 9, 9, 9, 9                    // Quad9
#endif
#ifndef UPSTREAM_PORT
#define UPSTREAM_PORT 53
#endif
static const IPAddress UPSTREAM(UPSTREAM_IP);   // compile-time fallback
static IPAddress upstreamDns;          // runtime upstream, see upstreamApply()
static const uint16_t DNS_PORT = 53;
static const char* BLOCKLIST_PATH = "/blocklist.bin";
static const int HASH_BYTES = 5;
static const uint64_t HASH_MASK = (1ULL << (HASH_BYTES * 8)) - 1;
// Overridable from build_flags (see platformio.ini): the ESP8266 gets a 1 MB app slot
// and ~80 KB of RAM, so it runs with a smaller index, cache and client/custom tables.
#ifndef INDEX_ENTRIES
#define INDEX_ENTRIES 4096   // 20 KB first-level flash index
#endif
#ifndef CACHE_SIZE
#define CACHE_SIZE 256       // must be power of 2
#endif
// MAX_RANGE must stay >= ceil(numHashes / INDEX_ENTRIES): inFlash() clamps the bucket
// it scans to MAX_RANGE hashes, so a smaller MAX_RANGE silently misses hashes that
// land in an overfull bucket. The default 112,556-domain list over INDEX_ENTRIES
// buckets is ~110 hashes/bucket, so MAX_RANGE=256 has headroom.
#ifndef MAX_RANGE
#define MAX_RANGE 256        // max hashes per index bucket (fine up to ~1M hashes; flash holds far fewer)
#endif

// ---- globals ----
WiFiUDP dnsServer, upstreamCli;
WebServer web(80);
File blocklist;
uint32_t numHashes = 0, totalBlocked = 0, totalAllowed = 0;
static uint32_t dnsErrors = 0, cnameBlocked = 0, latencySamples = 0, latencyAvg = 0, latencyLast = 0;
static const int MAX_ALLOW = 48;
static String allowDom[MAX_ALLOW]; static int numAllow = 0;
#if defined(ESP8266)
static constexpr unsigned RESPONSE_CACHE_SLOTS = 4;
#else
static constexpr unsigned RESPONSE_CACHE_SLOTS = 16;
#endif
static DnsResponseCache<RESPONSE_CACHE_SLOTS> responseCache;
static uint32_t cacheHits=0, cacheMisses=0, cacheBypass=0, upstreamTimeouts=0, failoverEvents=0;
static uint8_t originalQuery[1536];
static const IPAddress quad9Secondary(149,112,112,112);
uint8_t buf[1536];   // fits any non-fragmented UDP reply (EDNS answers can exceed 512)

// first-level flash index (sorted sample hashes) + small direct-mapped cache
static uint8_t blIndex[INDEX_ENTRIES][HASH_BYTES];
static uint8_t cacheKey[CACHE_SIZE][HASH_BYTES];
static uint8_t cacheRes[CACHE_SIZE];
static uint8_t cacheValid[CACHE_SIZE];
static uint8_t rangeBuf[MAX_RANGE * HASH_BYTES];

#ifndef MAX_CLIENTS
#define MAX_CLIENTS 96
#endif
#ifndef MAX_CUSTOM
#define MAX_CUSTOM 200
#endif
struct Dev { uint32_t ip; uint8_t mac[6]; uint32_t blocked, allowed, errors, lastSeen, lastMacCheck, firstSeen, hits, misses, bypassCache, rttSum, rttN, cn; bool banned, bypass; };
Dev clients[MAX_CLIENTS]; int numClients = 0;

String customDom[MAX_CUSTOM]; uint64_t customHash[MAX_CUSTOM]; int numCustom = 0;

static const int MAX_BAN = 32;
uint32_t bannedIP[MAX_BAN]; int numBanned = 0;

// remote blocklist auto-update
String updateUrl = "";              // URL of a prebuilt blocklist.bin (e.g. GitHub release asset)
uint32_t updateIntervalH = 24;      // hours between auto-fetches
uint32_t lastCheckMs = 0;
String updateStatus = "never";

// WiFi provisioning (captive portal)
Preferences prefs;
DNSServer   dnsPortal;
String      portalOpts;             // <option> list of scanned networks, built once at portal start

// blocking pause (Pi-hole-style "disable for a while")
bool     blockingOn = true;
uint32_t resumeAt   = 0;            // millis() to auto-resume; 0 = paused indefinitely / not paused

// ---------- platform shims ----------
#if defined(ESP8266)
// The ESP8266EX has no internal temperature sensor. Same name/signature as the ESP32
// core's temperatureRead() so the stats JSON is identical on both boards.
static float temperatureRead() { return 0.0f; }
#endif

// ---------- hashing / matching ----------
static uint64_t fnv40(const char* s, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 0x100000001b3ULL; }
  return h & HASH_MASK;
}
static inline uint64_t unpackHash(const uint8_t* b) {
  uint64_t v = 0;
  for (int k = 0; k < HASH_BYTES; k++) v |= (uint64_t)b[k] << (8 * k);
  return v;
}
static inline void packHash(uint64_t h, uint8_t* b) {
  for (int k = 0; k < HASH_BYTES; k++) { b[k] = (uint8_t)h; h >>= 8; }
}

static void buildFlashIndex() {
  memset(cacheValid, 0, sizeof(cacheValid));
  if (!blocklist || numHashes == 0) return;
  for (int i = 0; i < INDEX_ENTRIES; i++) {
    uint32_t pos = (uint32_t)((uint64_t)i * (numHashes - 1) / (INDEX_ENTRIES - 1));
    blocklist.seek((uint32_t)pos * HASH_BYTES);
    blocklist.read(blIndex[i], HASH_BYTES);
  }
  for (int i = 0; i < CACHE_SIZE; i++) cacheValid[i] = 0;
}

static bool inFlash(uint64_t h) {
  if (numHashes == 0) return false;
  uint64_t first = unpackHash(blIndex[0]);
  uint64_t last  = unpackHash(blIndex[INDEX_ENTRIES - 1]);
  if (h < first || h > last) return false;

  int lo = 0, hi = INDEX_ENTRIES - 2, seg = 0;
  while (lo <= hi) {
    int mid = (lo + hi) >> 1;
    uint64_t midv = unpackHash(blIndex[mid]);
    if (midv < h) {
      seg = mid;
      lo = mid + 1;
    } else if (midv > h) {
      hi = mid - 1;
    } else {
      return true;
    }
  }

  uint32_t startPos = (uint32_t)((uint64_t)seg * (numHashes - 1) / (INDEX_ENTRIES - 1));
  uint32_t endPos   = (uint32_t)((uint64_t)(seg + 1) * (numHashes - 1) / (INDEX_ENTRIES - 1));
  if (endPos >= numHashes) endPos = numHashes - 1;
  uint32_t rangeCount = endPos - startPos + 1;
  if (rangeCount > (uint32_t)MAX_RANGE) rangeCount = MAX_RANGE;

  blocklist.seek((uint32_t)startPos * HASH_BYTES);
  blocklist.read(rangeBuf, (uint32_t)rangeCount * HASH_BYTES);

  for (uint32_t i = 0; i < rangeCount; i++) {
    uint64_t v = unpackHash(rangeBuf + i * HASH_BYTES);
    if (v == h) return true;
    if (v > h) break;
  }
  return false;
}

static bool inCustom(uint64_t h) { for (int i = 0; i < numCustom; i++) if (customHash[i] == h) return true; return false; }

// Only flash results are cached: the flash list only changes via reopenBlocklist(), which
// rebuilds the index and clears the cache. Custom domains change at runtime, so they're
// checked uncached (a short linear scan) to avoid serving stale answers.
static bool isBlockedHash(uint64_t h) {
  if (inCustom(h)) return true;
  uint32_t slot = h & (CACHE_SIZE - 1);
  if (cacheValid[slot]) {
    uint8_t want[HASH_BYTES]; packHash(h, want);
    bool same = true;
    for (int k = 0; k < HASH_BYTES; k++) if (cacheKey[slot][k] != want[k]) { same = false; break; }
    if (same) return cacheRes[slot] != 0;
  }
  bool res = inFlash(h);
  cacheValid[slot] = 1;
  cacheRes[slot] = res ? 1 : 0;
  packHash(h, cacheKey[slot]);
  return res;
}

// Allow rules take precedence and cover descendants, with a label boundary.
static bool allowedDomain(const char* domain) {
  size_t n = strlen(domain);
  for (int i = 0; i < numAllow; ++i) {
    size_t k = allowDom[i].length();
    if (n >= k && strcmp(domain + n - k, allowDom[i].c_str()) == 0 &&
        (n == k || domain[n-k-1] == '.')) return true;
  }
  return false;
}
static bool normalizeRule(String& d) {
  d.trim(); d.toLowerCase();
  if (d.endsWith(".")) d.remove(d.length()-1);
  if (d.startsWith("www.")) d.remove(0,4); // retain V1 hash normalization
  if (d.length() > 249 || d.indexOf('.') <= 0) return false;
  int label = 0;
  for (unsigned i=0; i<d.length(); ++i) {
    char c=d[i];
    if (c=='.') { if (!label || d[i-1]=='-') return false; label=0; continue; }
    if (!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_')) return false;
    if ((!label && c=='-') || ++label>63) return false;
  }
  return label>0 && d[d.length()-1]!='-';
}
static void loadAllow() {
  File f=LittleFS.open("/allow.txt","r"); numAllow=0;
  if (!f) return;
  while(f.available() && numAllow<MAX_ALLOW) { String d=f.readStringUntil('\n'); if(normalizeRule(d)) allowDom[numAllow++]=d; }
  f.close();
}
static bool saveAllow() {
  File f=LittleFS.open("/allow.new","w"); if(!f) return false;
  bool ok=true;
  for(int i=0;i<numAllow;++i) if(f.println(allowDom[i])!=allowDom[i].length()+2) ok=false;
  f.close();
  if(!ok || !LittleFS.rename("/allow.new","/allow.txt")) { LittleFS.remove("/allow.new"); return false; }
  return true;
}
static bool isBlocked(const char* domain) {
  if (allowedDomain(domain)) return false;
  const char* p = domain;
  while (p && *p) {
    uint64_t h = fnv40(p, strlen(p));
    if (isBlockedHash(h)) return true;
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break; p = next;
  }
  return false;
}

// ---------- persistence ----------
static void loadCustom() {
  numCustom = 0; File f = LittleFS.open("/custom.txt", "r"); if (!f) return;
  while (f.available() && numCustom < MAX_CUSTOM) {
    String l = f.readStringUntil('\n'); l.trim(); l.toLowerCase();
    if (l.length() && l.indexOf('.') > 0) { customDom[numCustom] = l; customHash[numCustom] = fnv40(l.c_str(), l.length()); numCustom++; }
  }
  f.close();
}
static void saveCustom() { File f = LittleFS.open("/custom.txt", "w"); if (!f) return; for (int i = 0; i < numCustom; i++) f.println(customDom[i]); f.close(); }
static bool addCustom(String d) {
  if (!normalizeRule(d) || numCustom >= MAX_CUSTOM) return false;
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) return false;
  customDom[numCustom] = d; customHash[numCustom] = fnv40(d.c_str(), d.length()); numCustom++; saveCustom(); return true;
}
static void removeCustom(String d) {
  d.toLowerCase();
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) {
    for (int j = i; j < numCustom - 1; j++) { customDom[j] = customDom[j+1]; customHash[j] = customHash[j+1]; }
    numCustom--; saveCustom(); return;
  }
}
static bool isBannedIP(uint32_t ip) { for (int i = 0; i < numBanned; i++) if (bannedIP[i] == ip) return true; return false; }
static void loadBanned() {
  numBanned = 0; File f = LittleFS.open("/banned.txt", "r"); if (!f) return;
  while (f.available() && numBanned < MAX_BAN) { String l = f.readStringUntil('\n'); l.trim(); IPAddress ip; if (l.length() && ip.fromString(l)) bannedIP[numBanned++] = (uint32_t)ip; }
  f.close();
}
static bool saveBanned() {
  File f=LittleFS.open("/banned.new","w"); if(!f)return false;
  bool ok=true; for(int i=0;i<numBanned;i++){ String line=IPAddress(bannedIP[i]).toString(); if(f.println(line)!=line.length()+2)ok=false; }
  f.close(); if(!ok||!LittleFS.rename("/banned.new","/banned.txt")){LittleFS.remove("/banned.new");return false;} return true;
}

// Device labels are persisted independently of boot-session counters.
// MAC keys survive DHCP changes; IP keys are a fallback only when ARP is unavailable.
static const int MAX_LABELS = MAX_CLIENTS;
struct DeviceLabel { char key[18]; char name[33]; };
static DeviceLabel deviceLabels[MAX_LABELS]; static int numLabels=0;
static bool knownMac(const uint8_t* m) { for(int i=0;i<6;i++) if(m[i]) return true; return false; }
static String labelKey(const Dev& c) {
  if (!knownMac(c.mac)) return IPAddress(c.ip).toString();
  char key[18]; snprintf(key,sizeof(key),"%02x:%02x:%02x:%02x:%02x:%02x",c.mac[0],c.mac[1],c.mac[2],c.mac[3],c.mac[4],c.mac[5]); return String(key);
}
static bool validLabel(const String& name) {
  if(name.length()>32) return false;
  for(unsigned i=0;i<name.length();i++) { unsigned char c=name[i]; if(c<32 || c>126) return false; }
  return true;
}
static int labelIndex(const String& key) { for(int i=0;i<numLabels;i++) if(key==deviceLabels[i].key) return i; return -1; }
static bool validLabelKey(const String& key) {
  IPAddress ip; if(key.indexOf(':')<0) return ip.fromString(key);
  if(key.length()!=17) return false;
  for(int i=0;i<17;i++) { char c=key[i]; if(i%3==2 ? c!=':' : !((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return false; } return true;
}
static void loadLabels() {
  File f=LittleFS.open("/devices.tsv","r"); numLabels=0; if(!f) return;
  while(f.available() && numLabels<MAX_LABELS) {
    String line=f.readStringUntil('\n'); line.trim(); int tab=line.indexOf('\t'); if(tab<0) continue;
    String k=line.substring(0,tab), n=line.substring(tab+1); if(!validLabelKey(k)||!validLabel(n)||!n.length()||labelIndex(k)>=0) continue;
    k.toCharArray(deviceLabels[numLabels].key,18); n.toCharArray(deviceLabels[numLabels].name,33); numLabels++;
  } f.close();
}
static bool saveLabels() {
  File f=LittleFS.open("/devices.new","w"); if(!f) return false;
  bool ok=true; for(int i=0;i<numLabels;i++) { String line=String(deviceLabels[i].key)+"\t"+deviceLabels[i].name; if(f.println(line)!=line.length()+2) ok=false; }
  f.close(); if(!ok || !LittleFS.rename("/devices.new","/devices.tsv")) { LittleFS.remove("/devices.new"); return false; } return true;
}
static String deviceName(const Dev& c) { int i=labelIndex(labelKey(c)); return i>=0?String(deviceLabels[i].name):String(""); }
// Opt-in, volatile recent blocks only; no allowed-domain history and no flash writes.
struct BlockEvent { uint32_t ip, at; char domain[96]; uint8_t reason; };
static BlockEvent recentBlocks[16]; static uint8_t recentNext=0,recentCount=0; static bool recentEnabled=false;
static void recordBlock(uint32_t ip,const char* domain,uint8_t reason) {
  if(!recentEnabled) return; BlockEvent& e=recentBlocks[recentNext]; e.ip=ip; e.at=millis(); e.reason=reason;
  strncpy(e.domain,domain,sizeof(e.domain)-1); e.domain[sizeof(e.domain)-1]=0;
  recentNext=(recentNext+1)%16; if(recentCount<16) recentCount++;
}

// Bounded opt-in query log; no flash writes. Separate from legacy blocked-only log.
struct QueryEvent { uint32_t ip, at; uint16_t type, elapsed; uint8_t result, reason; char domain[96]; };
#if defined(ESP8266)
static constexpr unsigned QUERY_SLOTS=16;
#else
static constexpr unsigned QUERY_SLOTS=32;
#endif
static QueryEvent queryEvents[QUERY_SLOTS];
static unsigned queryNext=0, queryCount=0;
static uint8_t queryMode=0; // 0 off, 1 blocked only, 2 all parsed requests
static uint32_t typeCounts[5]={}; // A, AAAA, HTTPS, PTR, other
static uint32_t wifiReconnects=0;
static void recordQuery(uint32_t ip,const char* domain,uint16_t type,uint8_t result,uint8_t reason,uint32_t elapsed) {
  typeCounts[type==1?0:type==28?1:type==65?2:type==12?3:4]++;
  if(!queryMode || (queryMode==1 && result!=1)) return;
  QueryEvent& e=queryEvents[queryNext]; e.ip=ip; e.at=millis(); e.type=type; e.result=result; e.reason=reason; e.elapsed=(uint16_t)(elapsed>65535?65535:elapsed);
  strncpy(e.domain,domain,sizeof(e.domain)-1); e.domain[sizeof(e.domain)-1]=0;
  queryNext=(queryNext+1)%QUERY_SLOTS; if(queryCount<QUERY_SLOTS) queryCount++;
}
// ---------- client table ----------
static void getMac(uint32_t ip, uint8_t* mac) {
  memset(mac, 0, 6);
#if !defined(ESP8266)
  ip4_addr_t ipa; ipa.addr = ip;
  struct eth_addr* eth = nullptr; const ip4_addr_t* ipret = nullptr;
  for (struct netif* nif = netif_list; nif; nif = nif->next)
    if (etharp_find_addr(nif, &ipa, &eth, &ipret) >= 0 && eth) { memcpy(mac, eth->addr, 6); return; }
#else
  (void)ip;   // the ESP8266 exposes no ARP table; clients are identified by IP
#endif
}
static Dev* getClient(uint32_t ip) {
  uint32_t now=millis();
  for(int i=0;i<numClients;i++) if(clients[i].ip==ip) {
    Dev& c=clients[i]; uint32_t interval=knownMac(c.mac)?30000:1000;
    if(now-c.lastMacCheck>=interval) {
      uint8_t mac[6]; getMac(ip,mac); c.lastMacCheck=now;
      if(!knownMac(mac)) c.bypass=false;
      if(knownMac(mac)) {
        if(knownMac(c.mac)&&memcmp(c.mac,mac,6)!=0) { c.blocked=c.allowed=c.errors=c.hits=c.misses=c.bypassCache=c.rttSum=c.rttN=c.cn=0; c.firstSeen=now; c.bypass=false; }
        memcpy(c.mac,mac,6);
      }
    }
    c.lastSeen=now; return &c;
  }
  if(numClients<MAX_CLIENTS) {
    Dev* c=&clients[numClients++]; c->ip=ip; c->blocked=c->allowed=c->errors=0; c->lastSeen=c->lastMacCheck=c->firstSeen=now; c->banned=isBannedIP(ip); getMac(ip,c->mac); return c;
  }
  return nullptr;
}

// ---------- upstream resolver ----------
// Allowed lookups are forwarded to one of:
//   built-in (default) - the compile-time UPSTREAM_IP (Quad9). Independent of the LAN, which
//                        matters because this box is often the BACKUP for a Pi-hole/AdGuard
//                        that the router hands out over DHCP; forwarding there would fail
//                        exactly when the backup is needed.
//   router             - the DNS the router hands out over DHCP (else the gateway), opt-in.
//   custom             - an address set on the dashboard.
// Persisted in /upstream.cfg ("router" or an IPv4 address; absent = built-in).
enum UpstreamMode { UP_BUILTIN, UP_ROUTER, UP_CUSTOM };
static UpstreamMode upstreamMode = UP_BUILTIN;
static IPAddress    upstreamSaved;               // the custom address, when UP_CUSTOM
static const char*  upstreamSource = "built-in";
// 0.0.0.0 and 255.255.255.255 parse as valid IPv4 but would silently stop all forwarding.
static bool usableResolver(const IPAddress& ip) { return (uint32_t)ip != 0 && (uint32_t)ip != 0xFFFFFFFF; }
static void upstreamApply() {
  responseCache.clear();
  const IPAddress self = WiFi.localIP();
  if (upstreamMode == UP_CUSTOM && usableResolver(upstreamSaved) && upstreamSaved != self) { upstreamDns = upstreamSaved; upstreamSource = "custom"; return; }
  if (upstreamMode == UP_ROUTER) {
    const IPAddress dhcp = WiFi.dnsIP(), gw = WiFi.gatewayIP();
    if ((uint32_t)dhcp != 0 && dhcp != self) { upstreamDns = dhcp; upstreamSource = "router (dhcp)"; return; }
    if ((uint32_t)gw != 0 && gw != self)     { upstreamDns = gw;   upstreamSource = "router (gateway)"; return; }
  }
  upstreamDns = UPSTREAM; upstreamSource = "built-in";
}
static void upstreamLoad() {
  upstreamMode = UP_BUILTIN;
  File f = LittleFS.open("/upstream.cfg", "r");
  if (f) {
    String l = f.readStringUntil('\n'); l.trim(); f.close();
    IPAddress ip;
    if (l == "router") upstreamMode = UP_ROUTER;
    else if (l.length() && ip.fromString(l) && usableResolver(ip)) { upstreamSaved = ip; upstreamMode = UP_CUSTOM; }
  }
  upstreamApply();
}
static void upstreamSave() {
  if (upstreamMode == UP_BUILTIN) { LittleFS.remove("/upstream.cfg"); return; }
  File f = LittleFS.open("/upstream.cfg", "w"); if (!f) return;
  f.println(upstreamMode == UP_ROUTER ? String("router") : upstreamSaved.toString()); f.close();
}

// ---------- DNS ----------
static size_t parseQuery(const uint8_t* pkt, int len, char* out, uint16_t* qtype, int* qend) {
  if (len < 17 || (pkt[2] & 0xF8) || pkt[4] != 0 || pkt[5] != 1) return 0; int i = 12; size_t o = 0;
  while (i < len) { uint8_t l = pkt[i++]; if (l == 0) break; if (l & 0xC0) return 0;
    if (o + l + 1 >= 250 || i + l > len) return 0; if (o) out[o++] = '.';
    for (uint8_t k = 0; k < l; k++) { unsigned ch=pkt[i++]; if(ch<33 || ch>126 || ch=='.') return 0; out[o++] = tolower(ch); } }
  out[o] = 0; if (i==0 || pkt[i-1]!=0 || i + 4 > len || pkt[i+2] != 0 || pkt[i+3] != 1) return 0; *qtype = (pkt[i] << 8) | pkt[i + 1]; *qend = i + 4;
  if (o > 4 && strncmp(out, "www.", 4) == 0) { memmove(out, out + 4, o - 3); o -= 4; }
  return o;
}
static int buildBlocked(int qend, uint16_t qtype) {
  buf[2] = 0x81; buf[3] = 0x80; buf[6] = 0; buf[7] = (qtype == 1) ? 1 : 0; buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = 0;
  if (qtype != 1) return qend;
  const uint8_t ans[] = {0xC0,0x0C, 0,1, 0,1, 0,0,1,0x2C, 0,4, 0,0,0,0};
  memcpy(buf + qend, ans, sizeof(ans)); return qend + sizeof(ans);
}
// Forward to upstream and wait for the reply that actually belongs to THIS query.
// Issue #10: after one timeout the late reply used to sit in the socket and get relayed
// to the next client (every answer shifted by one). Now: drain stale datagrams first,
// send with a fresh random txid, and only accept a reply whose txid, question section,
// and source address/port match. The client's own txid is restored on the way back.
static int forwardUpstream(int qlen, int qend, const IPAddress& resolver, uint32_t timeoutMs) {
  memcpy(buf,originalQuery,qlen);
  upstreamCli.flush();                                   // release any half-read buffer
  while (upstreamCli.parsePacket() > 0) upstreamCli.flush();   // drop stale late replies
  const uint8_t cid0 = buf[0], cid1 = buf[1];
#if defined(ESP8266)
  const uint16_t wid = (uint16_t)ESP.random();   // the ESP8266 core's EspClass has random()
#else
  const uint16_t wid = (uint16_t)esp_random();    // ESP32's EspClass has no random()
#endif
  uint8_t q[260]; int ql = qend - 12;
  const bool haveQ = ql > 0 && ql <= (int)sizeof(q) && qend <= qlen;
  if (haveQ) memcpy(q, buf + 12, ql);
  buf[0] = wid >> 8; buf[1] = wid & 0xFF;
  if(!upstreamCli.beginPacket(resolver, UPSTREAM_PORT)) return 0;
  if(upstreamCli.write(buf, qlen)!=(size_t)qlen) { upstreamCli.endPacket(); return 0; }
  if(!upstreamCli.endPacket()) return 0;
  const uint32_t t0 = millis();
  while (millis() - t0 < timeoutMs) {                    // deadline, not a retry count
    int sz = upstreamCli.parsePacket();
    if (sz <= 0) { delay(1); continue; }
    const bool fromUp = upstreamCli.remoteIP() == resolver && upstreamCli.remotePort() == UPSTREAM_PORT;
    int n = upstreamCli.read(buf, sizeof(buf));
    upstreamCli.flush();                                 // oversized datagram can't strand rx_buffer
    if (!fromUp || n < 12 || n != sz || sz > (int)sizeof(buf) || (buf[2] & 0xF8)!=0x80 || buf[4]!=0 || buf[5]!=1) continue;
    if (buf[0] != (wid >> 8) || buf[1] != (wid & 0xFF)) continue;
    if (haveQ && (n < 12 + ql || memcmp(buf + 12, q, ql) != 0)) continue;
    buf[0] = cid0; buf[1] = cid1;
    return n;
  }
  return 0;
}
// Only enable same-policy failover for the standard built-in Quad9 address.
// Custom/router DNS may implement private zones or different policy; never leak to public fallback.
static bool quad9FailoverEnabled() {
  return upstreamMode==UP_BUILTIN && upstreamDns==IPAddress(9,9,9,9) && UPSTREAM_PORT==53;
}
static int resolveUpstream(int qlen,int qend) {
  int n=forwardUpstream(qlen,qend,upstreamDns,1000);
  if(n>0) return n;
  upstreamTimeouts++;
  if(quad9FailoverEnabled()) {
    n=forwardUpstream(qlen,qend,quad9Secondary,750);
    if(n>0) { failoverEvents++; return n; }
    upstreamTimeouts++;
  }
  return 0;
}
static int buildServfail(int qend) {
  memcpy(buf,originalQuery,qend);
  buf[2]=0x80|(buf[2]&1);buf[3]=0x82;
  memset(buf+6,0,6);return qend;
}
// Drain a whole RX burst per call (capped, so web/OTA still get a turn) instead of
// one packet per loop iteration. Returns true if any query was handled this call.
static bool handleDns() {
  bool did = false;
  for (int budget = 0; budget < 16; budget++) {
    int sz = dnsServer.parsePacket(); if (sz <= 0) break;
    did = true;
    IPAddress cip = dnsServer.remoteIP(); uint16_t cport = dnsServer.remotePort();
    int qlen = dnsServer.read(buf, sizeof(buf));
    dnsServer.flush();
    if (qlen < 13 || sz > (int)sizeof(buf)) { dnsErrors++; continue; }
    char domain[256]; uint16_t qtype = 0; int qend = qlen;
    size_t dl = parseQuery(buf, qlen, domain, &qtype, &qend);
    if (!dl) { dnsErrors++; continue; }
    Dev* c = getClient((uint32_t)cip);
    bool ban = isBannedIP((uint32_t)cip);
    const uint32_t queryStarted=millis(); bool hit=false;
    const bool filtering=blockingOn && !(c && c->bypass);
    bool blocked = ban || (filtering && isBlocked(domain));
    uint8_t reason=ban?2:0;
    int rlen; bool failed=false; const uint32_t attemptsBefore=upstreamTimeouts;
    if (blocked) rlen = buildBlocked(qend, qtype);
    else {
      memcpy(originalQuery,buf,qlen);
      const bool eligible=dcEligible(originalQuery,qlen,qend);
      rlen=eligible?responseCache.get(originalQuery,qlen,millis(),buf):0;
      if(rlen>0) { cacheHits++; hit=true; if(c)c->hits++; }
      else {
        if(eligible) { cacheMisses++; if(c)c->misses++; } else { cacheBypass++; if(c)c->bypassCache++; }
        uint32_t started=millis();
        rlen=resolveUpstream(qlen,qend);
        if(rlen>0) {
          latencyLast=millis()-started;
          latencyAvg=latencySamples?(latencyAvg*7+latencyLast+4)/8:latencyLast;
          latencySamples++; if(c) { c->rttSum+=latencyLast; c->rttN++; }
          if(eligible) responseCache.put(originalQuery,qlen,qend,buf,rlen,millis());
        }
      }
      if(rlen>0) {
        if(filtering && !allowedDomain(domain) && dnsHasBlockedAlias(buf,rlen,qend,domain,isBlocked)) {
          rlen=buildBlocked(qend,qtype);blocked=true;cnameBlocked++;if(c)c->cn++;reason=1;
        }
      } else {
        dnsErrors++;if(c)c->errors++;failed=true;rlen=buildServfail(qend);
      }
    }
    if (blocked) { totalBlocked++; if(c) c->blocked++; recordBlock((uint32_t)cip,domain,reason); }
    else if (rlen>0 && !failed) { totalAllowed++; if(c) c->allowed++; }
    recordQuery((uint32_t)cip,domain,qtype,blocked?1:failed?3:hit?2:0,reason,millis()-queryStarted);
    if (rlen > 0) { dnsServer.beginPacket(cip, cport); dnsServer.write(buf, rlen); dnsServer.endPacket(); }
    if(failed || attemptsBefore!=upstreamTimeouts) break; // yield to HTTP/OTA after a failed upstream attempt
  }
  return did;
}

// ---------- web ----------
static String macStr(const uint8_t* m) { char s[18]; snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", m[0],m[1],m[2],m[3],m[4],m[5]); return String(s); }
static String jesc(const String& s) { String o; for (char ch : s) { unsigned char c=ch; if (ch == '"' || ch == '\\') { o += '\\'; o += ch; } else if(c<32 || c>=127) { char tmp[7]; snprintf(tmp,sizeof(tmp),"\\u%04x",(unsigned)c); o+=tmp; } else o+=ch; } return o; }
// HTML text/attribute escaping for the setup portal. jesc() covers JSON (stats
// endpoint); the portal builds HTML, and its inputs — a scanned SSID, the
// submitted WiFi name — are attacker-controllable during provisioning (the
// portal AP is open, and a nearby attacker can also broadcast an SSID of their
// choosing). Without escaping both, a crafted SSID/name is reflected script
// into the setup page, the same class as the dashboard XSS fixed earlier.
static String htmlEscape(const String& s) {
  String o; o.reserve(s.length());
  for (char ch : s) {
    switch (ch) {
      case '&':  o += "&amp;";  break;
      case '<':  o += "&lt;";   break;
      case '>':  o += "&gt;";   break;
      case '"':  o += "&quot;"; break;
      case '\'': o += "&#39;";  break;
      default:   o += ch;
    }
  }
  return o;
}

#include "page.h"   // dashboard HTML (PROGMEM) — see issue #6

static size_t fsFree();
static void handleStats() {
  if (!web.authenticate(WEB_USER, WEB_PASS)) { web.requestAuthentication(); return; }
  web.sendHeader("Cache-Control", "no-store");
  uint32_t up = millis() / 1000;
  char ut[24]; snprintf(ut, sizeof(ut), "%lud %luh %lum", up/86400, (up%86400)/3600, (up%3600)/60);
  String j = "{\"ip\":\"" + WiFi.localIP().toString() + "\",\"blocked\":" + totalBlocked + ",\"allowed\":" + totalAllowed +
             ",\"domains\":" + numHashes + ",\"rssi\":" + WiFi.RSSI() + ",\"temp\":" + String(temperatureRead(), 1) +
             ",\"heap\":" + ESP.getFreeHeap() + ",\"uptime\":\"" + ut + "\"" +
             ",\"dns\":\"" + upstreamDns.toString() + "\",\"dnsSource\":\"" + upstreamSource + "\"" +
             ",\"upurl\":\"" + jesc(updateUrl) + "\",\"upiv\":" + updateIntervalH + ",\"upstat\":\"" + jesc(updateStatus) + "\"" +
             ",\"blocking\":" + (blockingOn ? "true" : "false") +
             ",\"resumeIn\":" + (uint32_t)(!blockingOn && resumeAt ? (resumeAt - millis()) / 1000 : 0) +
             ",\"defcreds\":" + ((strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0) ? "true" : "false") +
             ",\"clients\":[";
  for (int i = 0; i < numClients; i++) { Dev& c = clients[i]; IPAddress ip(c.ip);
    j += (i ? "," : ""); j += "{\"ip\":\"" + ip.toString() + "\",\"mac\":\"" + macStr(c.mac) + "\",\"blocked\":" + c.blocked + ",\"allowed\":" + c.allowed + ",\"banned\":" + (c.banned?"true":"false") + ",\"name\":\"" + jesc(deviceName(c)) + "\",\"identity\":\"" + labelKey(c) + "\",\"errors\":" + c.errors + ",\"lastSeenSec\":" + String((millis()-c.lastSeen)/1000) + ",\"firstSeenSec\":" + String((millis()-c.firstSeen)/1000) + ",\"hits\":"+String(c.hits)+",\"misses\":"+String(c.misses)+",\"cacheBypass\":"+String(c.bypassCache)+",\"rttN\":"+String(c.rttN)+",\"rttAvg\":"+String(c.rttN?c.rttSum/c.rttN:0)+",\"cname\":"+String(c.cn)+",\"bypass\":"+(c.bypass?"true":"false")+"}"; }
  j += "],\"custom\":[";
  for (int i = 0; i < numCustom; i++) { j += (i ? "," : ""); j += "\"" + jesc(customDom[i]) + "\""; }
  j += "],\"allow\":[";
  for(int i=0;i<numAllow;++i) { if(i) j+=","; j+="\""+jesc(allowDom[i])+"\""; }
  j += "],\"errors\":" + String(dnsErrors) + ",\"cnameBlocked\":" + String(cnameBlocked) +
       ",\"latencyLast\":" + String(latencyLast) + ",\"latencyAvg\":" + String(latencyAvg) +
       ",\"latencySamples\":" + String(latencySamples) + ",\"fsFree\":" + String((unsigned long)fsFree()) + ",\"recentEnabled\":" + (recentEnabled?"true":"false") + ",\"recent\":[";
  for(int i=0;i<recentCount;i++) { const BlockEvent& e=recentBlocks[(recentNext+15-i)%16]; if(i) j+=",";
    j+="{\"ip\":\""+IPAddress(e.ip).toString()+"\",\"domain\":\""+jesc(String(e.domain))+"\",\"age\":"+String((millis()-e.at)/1000)+",\"reason\":"+String(e.reason)+"}";
  } j+="]";
#if !defined(ESP8266)
  j+=",\"minHeap\":"+String(ESP.getMinFreeHeap());
#endif
  j+=",\"responseCacheHits\":"+String(cacheHits)+",\"responseCacheMisses\":"+String(cacheMisses)+",\"responseCacheBypass\":"+String(cacheBypass)+
      ",\"responseCacheEntries\":"+String(responseCache.count(millis()))+",\"responseCacheCapacity\":"+String(RESPONSE_CACHE_SLOTS)+
      ",\"upstreamTimeouts\":"+String(upstreamTimeouts)+",\"failoverEvents\":"+String(failoverEvents)+
      ",\"backupDns\":\""+String(quad9FailoverEnabled()?"149.112.112.112":"disabled")+"\"";
  j+=",\"version\":\"2.3-integrated\",\"uptimeSec\":"+String(up)+",\"wifiReconnects\":"+String(wifiReconnects)+",\"queryMode\":"+String(queryMode)+",\"queryCapacity\":"+String(QUERY_SLOTS)+",\"queryTypes\":[";
  for(unsigned i=0;i<5;i++) { if(i)j+=","; j+=String(typeCounts[i]); }
  j+="],\"queries\":[";
  for(unsigned i=0;i<queryCount;i++) { const QueryEvent& e=queryEvents[(queryNext+QUERY_SLOTS-1-i)%QUERY_SLOTS]; if(i)j+=",";
    j+="{\"ip\":\""+IPAddress(e.ip).toString()+"\",\"domain\":\""+jesc(String(e.domain))+"\",\"age\":"+String((millis()-e.at)/1000)+",\"type\":"+String(e.type)+",\"result\":"+String(e.result)+",\"reason\":"+String(e.reason)+",\"ms\":"+String(e.elapsed)+"}";
  }
  j+="]";
#if !defined(ESP8266)
  j+=",\"fsTotal\":"+String((unsigned long)LittleFS.totalBytes())+",\"sketchSize\":"+String(ESP.getSketchSize())+",\"otaFree\":"+String(ESP.getFreeSketchSpace())+",\"flashSize\":"+String(ESP.getFlashChipSize())+",\"cpuMHz\":"+String(ESP.getCpuFreqMHz());
#endif
  j+="}";
  web.send(200, "application/json", j);
}
// Upstream shipped every state-changing/OTA endpoint with zero authentication —
// anyone on the LAN could reflash firmware or rewrite the blocklist. Gate them.
//
// Basic Auth alone isn't enough here: these are GET endpoints with side effects,
// and browsers auto-attach cached Basic Auth credentials to *any* request to an
// already-authenticated origin — including one triggered by a completely
// unrelated page the victim's browser visits later (e.g. <img src="http://
// c3adblock.local/forgetwifi">). That's CSRF, and it defeats the LAN-attacker
// threat model entirely: the attacker doesn't need network access, just to get
// the victim's browser to fire one request. A custom header can't be attached
// by a plain <img>/<form> CSRF vector (only same-origin fetch() can set it, and
// that's exactly what the dashboard's own JS does), so requiring one blocks the
// drive-by case without needing TLS, cookies, or a token endpoint.
static const char* CSRF_HEADER = "X-Requested-With";
static const char* CSRF_VALUE  = "c3-adblock";
static bool requireAuth() {
  if (web.header(CSRF_HEADER) != CSRF_VALUE) { web.send(403, "text/plain", "missing CSRF header"); return false; }
  if (web.authenticate(WEB_USER, WEB_PASS)) return true;
  web.requestAuthentication();
  return false;
}
static void handleRename() {
  if(!requireAuth()) return;
  String key=web.arg("key"), name=web.arg("name"); name.trim();
  if(!validLabelKey(key)||!validLabel(name)||!web.hasArg("name")) { web.send(400,"text/plain","Name must be 0–32 printable ASCII characters"); return; }
  int i=labelIndex(key); bool seen=false; for(int n=0;n<numClients;n++) if(labelKey(clients[n])==key) seen=true;
  if(!seen && i<0) { web.send(404,"text/plain","Device not found; refresh and retry"); return; }
  if(i<0 && !name.length()) { web.send(200,"text/plain","Name cleared"); return; }
  if(i<0 && numLabels>=MAX_LABELS) { web.send(409,"text/plain","Name storage full"); return; }
  // Save only on changes; roll back memory if flash write/rename fails.
  if(i>=0 && name==deviceLabels[i].name) { web.send(200,"text/plain","Name unchanged"); return; }
  DeviceLabel old={}; int oldCount=numLabels;
  if(i<0) { i=numLabels++; key.toCharArray(deviceLabels[i].key,18); }
  else old=deviceLabels[i];
  if(!name.length()) { deviceLabels[i]=deviceLabels[numLabels-1]; numLabels--; }
  else name.toCharArray(deviceLabels[i].name,33);
  if(!saveLabels()) { if(!name.length()) deviceLabels[numLabels]=deviceLabels[i]; deviceLabels[i]=old; numLabels=oldCount; web.send(500,"text/plain","Name not saved: filesystem error"); return; }
  web.send(200,"text/plain",name.length()?"Device name saved":"Device name cleared");
}
static void handleDomainCheck() {
  if(!requireAuth()) return; String d=web.arg("d");
  if(!normalizeRule(d)) { web.send(400,"text/plain","Enter a valid domain, without a URL path"); return; }
  String result=allowedDomain(d.c_str())?"Allowlist override":(isBlocked(d.c_str())?"Matched local block rules":"No local block match");
  if(!blockingOn) result+=" (protection paused)"; web.send(200,"text/plain",result);
}
static void handleBan() {
  if (!requireAuth()) return;
  IPAddress ip; if (ip.fromString(web.arg("ip"))) { for(int i=0;i<numClients;i++) if(clients[i].ip==(uint32_t)ip) {
    if(web.hasArg("key") && web.arg("key")!=labelKey(clients[i])) {web.send(409,"text/plain","Identity changed");return;}
    uint32_t old[MAX_BAN]; memcpy(old,bannedIP,sizeof(old)); int oldN=numBanned; bool was=isBannedIP((uint32_t)ip);
    if(was){for(int k=0;k<numBanned;k++)if(bannedIP[k]==(uint32_t)ip){bannedIP[k]=bannedIP[--numBanned];break;}}
    else {if(numBanned>=MAX_BAN){web.send(409,"text/plain","Ban list full");return;}bannedIP[numBanned++]=(uint32_t)ip;}
    if(!saveBanned()){memcpy(bannedIP,old,sizeof(old));numBanned=oldN;web.send(500,"text/plain","Ban save failed");return;}
    clients[i].banned=!was;web.send(200,"text/plain","ok");return; } }
  web.send(404, "text/plain", "Client not found");
}

// ---------- blocklist swap (shared by upload + remote fetch) ----------
// A new list is written to /blocklist.new and only replaces the live list after it
// validates. If the filesystem has room for both, the live list stays in use the whole
// time (and survives a bad/truncated download). Insufficient space is rejected;
// the active blocklist must not be removed to make room.
static void reopenBlocklist() {
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  numHashes = blocklist ? blocklist.size() / HASH_BYTES : 0;
  buildFlashIndex();
}
static size_t fsFree() {
#if defined(ESP8266)
  FSInfo i; LittleFS.info(i); return i.totalBytes - i.usedBytes;
#else
  return LittleFS.totalBytes() - LittleFS.usedBytes();
#endif
}
static bool swapKeptLive = true;
static bool beginBlocklistSwap(size_t expected) {
  LittleFS.remove("/blocklist.new");
  return !expected || (fsFree() > 16384 && expected <= fsFree()-16384);
}
// Valid = non-empty, whole 5-byte entries, complete (if the size was announced), and
// strictly ascending. The ordering check rejects HTML error pages, other forks' formats
// and corrupted files, which the old "size % 5 == 0" test let through.
static bool validBlocklistFile(const char* path, size_t expectSize, String& why) {
  File f = LittleFS.open(path, "r");
  if (!f) { why = "missing"; return false; }
  size_t sz = f.size();
  if (!sz || sz % HASH_BYTES) { f.close(); why = "size " + String((unsigned)sz) + " not a multiple of 5"; return false; }
  if (expectSize && sz != expectSize) { f.close(); why = "truncated (" + String((unsigned)sz) + "/" + String((unsigned)expectSize) + " B)"; return false; }
  uint8_t b[HASH_BYTES * 100]; uint64_t prev = 0; bool first = true; size_t idx = 0;
  while (f.available()) {
    int n = f.read(b, sizeof(b)); if (n <= 0 || n % HASH_BYTES) { f.close(); why="short read"; return false; }
    for (int k = 0; k + HASH_BYTES <= n; k += HASH_BYTES, idx++) {
      uint64_t v = unpackHash(b + k);
      if (!first && v <= prev) { f.close(); why = "not a sorted blocklist (entry " + String((unsigned)idx) + ")"; return false; }
      prev = v; first = false;
    }
  }
  f.close(); if (idx != sz/HASH_BYTES) { why="short read"; return false; } return true;
}
static bool commitNewBlocklist(size_t expectSize, String& why) {   // /blocklist.new -> live
  if (!validBlocklistFile("/blocklist.new", expectSize, why)) { LittleFS.remove("/blocklist.new"); return false; }
  if (blocklist) blocklist.close();
  // LittleFS rename replaces the destination atomically on supported cores.
  bool ok=LittleFS.rename("/blocklist.new", BLOCKLIST_PATH);
  if(!ok) { why="rename failed; current list retained"; LittleFS.remove("/blocklist.new"); }
  reopenBlocklist(); return ok;
}

// ---------- OTA blocklist update (browser upload) ----------
static bool upOk = false;
static String upWhy;
static bool upAuthOk = false;
static File upFile;
static bool uploadReady=false; static size_t uploadBytes=0;
static void handleUploadDone() {
  if (!upAuthOk) { web.requestAuthentication(); return; }
  web.send(upOk ? 200 : 500, "text/plain", upOk ? String("ok") : "rejected: " + upWhy);
}
static void handleUpload() {
  HTTPUpload& u = web.upload();
  switch (u.status) {
    case UPLOAD_FILE_START:
      uploadReady=false; uploadBytes=0; upOk=false; upWhy="insufficient flash space or write failure";
      upAuthOk = web.header(CSRF_HEADER) == CSRF_VALUE && web.authenticate(WEB_USER, WEB_PASS);
      if (!upAuthOk) { Serial.println("[ota] blocklist upload: auth/CSRF check failed"); break; }
#if defined(ESP8266)
      uploadReady = beginBlocklistSwap(0);            // size unknown here: estimated from the live list
#else
      uploadReady = beginBlocklistSwap(web.clientContentLength());
#endif
      if (uploadReady) upFile = LittleFS.open("/blocklist.new", "w");
      uploadReady = uploadReady && (bool)upFile;
      Serial.printf("[ota] receiving %s\n", u.filename.c_str());
      break;
    case UPLOAD_FILE_WRITE:
      if (upAuthOk && uploadReady && upFile) { if(upFile.write(u.buf, u.currentSize)!=u.currentSize) uploadReady=false; else uploadBytes+=u.currentSize; }
      break;
    case UPLOAD_FILE_END:
      if (!upAuthOk) break;
      if (upFile) upFile.close();
      if (uploadReady && uploadBytes && uploadBytes==u.totalSize) upOk = commitNewBlocklist(uploadBytes, upWhy);
      else LittleFS.remove("/blocklist.new");
      Serial.printf("[ota] %s -> %u domains\n", upOk ? "OK" : "REJECTED", numHashes);
      break;
    case UPLOAD_FILE_ABORTED:
      if (!upAuthOk) break;
      if (upFile) upFile.close();
      LittleFS.remove("/blocklist.new"); if (!swapKeptLive) reopenBlocklist();
      Serial.println("[ota] aborted");
      break;
  }
}

// ---------- remote blocklist auto-update ----------
static void loadUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "r"); if (!f) return;
  updateUrl = f.readStringUntil('\n'); updateUrl.trim();
  String iv = f.readStringUntil('\n'); iv.trim(); if (iv.length()) updateIntervalH = iv.toInt();
  f.close(); if (updateIntervalH < 1) updateIntervalH = 1;
}
static void saveUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "w"); if (!f) return;
  f.println(updateUrl); f.println(updateIntervalH); f.close();
}
static bool fetchBlocklist(String url) {
  (void)url; updateStatus = "Remote updates disabled: authenticated downloads not implemented"; return false;
}

// ---------- firmware OTA (browser upload of firmware.bin -> reboot) ----------
static bool fwAuthOk = false, fwComplete=false, fwStarted=false;
static void handleFwUpdateDone() {
  if (!fwAuthOk) { web.requestAuthentication(); return; }
  bool ok = fwComplete && !Update.hasError(); fwComplete=false; fwAuthOk=false;
  web.send(ok ? 200 : 500, "text/plain", ok ? "ok, rebooting" : "firmware update failed");
  if (ok) { delay(300); ESP.restart(); }
}
static void handleFwUpload() {
  HTTPUpload& u = web.upload();
  if (u.status == UPLOAD_FILE_START) {
    fwComplete=false; fwStarted=false;
    fwAuthOk = web.header(CSRF_HEADER) == CSRF_VALUE && web.authenticate(WEB_USER, WEB_PASS);
    if (!fwAuthOk) { Serial.println("[fw-ota] auth/CSRF check failed, rejecting flash"); return; }
    Serial.printf("[fw-ota] %s\n", u.filename.c_str());
#if defined(ESP8266)
    // The ESP8266 Updater stages the image at (end of sketch space - size) and needs a
    // real size up front: UPDATE_SIZE_UNKNOWN overflows the sector rounding to 0, which
    // would stage the image on top of the LittleFS partition. Use the free sketch
    // space instead, exactly like the core's own WebUpdate example.
    uint32_t sz = (ESP.getFreeSketchSpace() - 0x1000) & 0xFFFFF000;
    fwStarted=Update.begin(sz); if(!fwStarted) Update.printError(Serial);
#else
    fwStarted=Update.begin(UPDATE_SIZE_UNKNOWN); if(!fwStarted) Update.printError(Serial);
#endif
  } else if (u.status == UPLOAD_FILE_WRITE) {
    if (!fwAuthOk) return;
    if(fwStarted && Update.write(u.buf, u.currentSize) != u.currentSize) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_END) {
    if (!fwAuthOk) return;
    fwComplete=fwStarted && u.totalSize>0 && !Update.hasError() && Update.end(true); fwStarted=false;
    if (fwComplete) Serial.printf("[fw-ota] %u bytes OK\n", u.totalSize);
    else { Update.printError(Serial);
#if !defined(ESP8266)
      Update.abort();
#endif
    }
  } else if (u.status == UPLOAD_FILE_ABORTED) {
    if (!fwAuthOk) return;
#if defined(ESP8266)
    Update.end(false);   // the ESP8266 Updater has no abort(): end(false) resets the
                         // updater state without staging the image
#else
    Update.abort();
#endif
    fwComplete=false; fwStarted=false; Serial.println("[fw-ota] aborted");
  }
}

// ---------- WiFi provisioning (captive portal) ----------
// Try provisioned NVS creds first, then the compile-time secrets.h creds as a
// fallback (so the maintainer's own device + source builders keep working). If
// neither connects, fall through to the config portal.
static bool hasCreds() {
  prefs.begin("wifi", true); bool nvs = prefs.getString("ssid", "").length() > 0; prefs.end();
  return nvs || (WIFI_SSID && *WIFI_SSID && strcmp(WIFI_SSID, "YOUR_WIFI_SSID") != 0);
}
static bool connectWiFi() {
  prefs.begin("wifi", true);
  String ss = prefs.getString("ssid", "");
  String pw = prefs.getString("pass", "");
  prefs.end();
  const char* ssid = ss.length() ? ss.c_str() : WIFI_SSID;
  const char* pass = ss.length() ? pw.c_str() : WIFI_PASS;
  if (!ssid || !*ssid || strcmp(ssid, "YOUR_WIFI_SSID") == 0) return false;  // unconfigured
  Serial.printf("WiFi: connecting to \"%s\"%s\n", ssid, ss.length() ? " (provisioned)" : " (secrets.h)");
  WiFi.mode(WIFI_STA); WiFi.setSleep(false); WiFi.begin(ssid, pass);
#if defined(WIFI_TX_POWER) && !defined(ESP8266)
  WiFi.setTxPower((wifi_power_t)WIFI_TX_POWER);    // e.g. -DWIFI_TX_POWER=WIFI_POWER_8_5dBm
#endif
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 30000) { delay(250); Serial.print("."); }
  Serial.println();
#if CONFIG_IDF_TARGET_ESP32C3 && !defined(WIFI_TX_POWER)
  // Some C3 SuperMini boards have a badly matched antenna and only work at reduced TX
  // power (#50). If full power didn't connect, retry once at 8.5 dBm before giving up.
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("WiFi: retrying at 8.5 dBm (C3 SuperMini antenna quirk)");
    WiFi.disconnect(); delay(200); WiFi.begin(ssid, pass); WiFi.setTxPower(WIFI_POWER_8_5dBm);
    t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) { delay(250); Serial.print("."); }
    Serial.println();
  }
#endif
  return WiFi.status() == WL_CONNECTED;
}

static void handlePortalRoot() {
  String html =
    "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
    "<title>C3 AdBlock setup</title>"
    "<body style='font:16px system-ui,sans-serif;max-width:420px;margin:36px auto;padding:0 16px;background:#0d1117;color:#c9d1d9'>"
    "<h2>&#128737; C3 AdBlock &mdash; WiFi setup</h2>"
    "<p style='color:#8b949e'>Pick your network and enter its password. The device restarts and joins it.</p>"
    "<form method=POST action=/wifisave>"
    // A real <select> is usable on every phone; the datalist this used to be
    // renders an affordance in several in-app browsers but no list, so picking
    // a network looked impossible. Typing the name still covers hidden APs.
    "<select name=s style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>" + portalOpts + "</select>"
    "<input name=s2 placeholder='or type the WiFi name' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<input name=p type=password placeholder='Password' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<button style='width:100%;padding:12px;margin-top:8px;border-radius:6px;border:0;background:#3fb950;color:#000;font-weight:600;cursor:pointer'>Connect</button>"
    "</form></body>";
  web.send(200, "text/html", html);
}
static void handleWifiSave() {
  String ss = web.arg("s2"); ss.trim();          // typed name wins
  if (!ss.length()) ss = web.arg("s");           // ...otherwise the picked one
  String pw = web.arg("p");
  if (!ss.length()) { web.send(400, "text/plain", "missing WiFi name"); return; }
  prefs.begin("wifi", false); prefs.putString("ssid", ss); prefs.putString("pass", pw); prefs.end();
  web.send(200, "text/html", "<!doctype html><meta charset=utf-8><body style='font:16px system-ui;text-align:center;margin-top:60px'>"
                             "&#9989; Saved. Restarting and joining <b>" + htmlEscape(ss) + "</b>&hellip;<br><br>"
                             "Reconnect your phone to your normal WiFi, then find the box at <b>c3adblock.local</b>.</body>");
  delay(900); ESP.restart();
}
// Never returns — blocks in the portal loop until creds are saved (then reboots).
static void startConfigPortal() {
  // Bring the radio up before the first scan. An unconfigured device gets here
  // straight from connectWiFi() without any WiFi call, and the first scan right
  // after boot can come back empty - which left the network list with no
  // entries at all. Start the station, then retry a few times.
  WiFi.mode(WIFI_STA);
  delay(200);
  int n = 0;
  for (int attempt = 1; attempt <= 3 && n <= 0; attempt++) {
    if (attempt > 1) delay(700);
    n = WiFi.scanNetworks();
    Serial.printf("[setup] scan %d/3: %d networks\n", attempt, n);
  }
  portalOpts = "<option value=''>-- pick your network --</option>";
  for (int i = 0; i < n && i < 15; i++) {
    const String s = WiFi.SSID(i);
    portalOpts += "<option value='" + htmlEscape(s) + "'>" + htmlEscape(s) + "</option>";
  }
  uint8_t mac[6]; WiFi.macAddress(mac);
  char ap[24]; snprintf(ap, sizeof(ap), "C3-AdBlock-%02X%02X", mac[4], mac[5]);
  WiFi.mode(WIFI_AP); WiFi.softAP(ap);
#if !defined(ESP8266)
  WiFi.setTxPower(WIFI_POWER_8_5dBm);          // the phone is right next to it; also avoids the
#endif                                         // C3 SuperMini antenna quirk that hides the AP (#50)
  IPAddress apIP = WiFi.softAPIP();
  dnsPortal.start(53, "*", apIP);              // catch-all -> phones pop the captive portal
  web.on("/", handlePortalRoot);
  web.on("/wifisave", HTTP_POST, handleWifiSave);
  web.onNotFound(handlePortalRoot);            // any captive-portal probe -> the form
  web.begin();
  Serial.printf("\n[setup] No WiFi. Join open network \"%s\" and a setup page pops up (or http://%s)\n",
                ap, apIP.toString().c_str());
  // A configured device that merely failed to join (router rebooting, weak signal) must not
  // get stuck here: if nobody is using the portal, reboot and retry WiFi every 3 minutes.
  const bool configured = hasCreds();
  uint32_t t0 = millis();
  while (true) {
    dnsPortal.processNextRequest(); web.handleClient(); delay(2);
    if (WiFi.softAPgetStationNum() > 0) t0 = millis();          // someone is setting it up
    if (configured && millis() - t0 > 180000UL) { Serial.println("[setup] retrying WiFi"); ESP.restart(); }
  }
}

void setup() {
  Serial.begin(115200); delay(300);
  Serial.println("\n[AegisDNS 2.3-integrated] booting");
#if defined(ESP8266)
  if (!LittleFS.begin()) Serial.println("LittleFS FAILED");  // ESP8266's begin() takes no args and auto-formats
#else
  if (!LittleFS.begin(false)) Serial.println("LittleFS FAILED");
#endif
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  if (blocklist) {
    numHashes = blocklist.size() / HASH_BYTES;
    Serial.printf("blocklist: %u domains\n", numHashes);
    buildFlashIndex();
  }
  loadCustom(); loadAllow(); loadBanned(); loadLabels(); loadUpdateCfg(); updateUrl=""; updateStatus="remote updates disabled in AegisDNS preview"; upstreamLoad();
  Serial.printf("custom: %d, banned: %d\n", numCustom, numBanned);
  Serial.printf("[mem] free heap %u bytes\n", (unsigned)ESP.getFreeHeap());

  // Hold BOOT at power-on to wipe saved WiFi and force the setup portal.
#if defined(ESP8266)
  const int BOOT_PIN = 0;     // ESP8266 FLASH button (GPIO0)
#elif CONFIG_IDF_TARGET_ESP32C3
  const int BOOT_PIN = 9;     // C3 BOOT button
#else
  const int BOOT_PIN = 0;     // classic ESP32 BOOT button (GPIO9 is a flash pin there)
#endif
  pinMode(BOOT_PIN, INPUT_PULLUP);
  if (digitalRead(BOOT_PIN) == LOW) { delay(60);
    if (digitalRead(BOOT_PIN) == LOW) { prefs.begin("wifi", false); prefs.clear(); prefs.end();
      Serial.println("[setup] BOOT held -> cleared saved WiFi"); } }

  if (!connectWiFi()) startConfigPortal();   // portal blocks + reboots on save; returns only when connected
  Serial.printf("WiFi up: %s\n", WiFi.localIP().toString().c_str());
  WiFi.setAutoReconnect(true);
  upstreamApply();                              // DHCP is up now (matters for "router" mode)
  Serial.printf("upstream DNS: %s (%s)\n", upstreamDns.toString().c_str(), upstreamSource);
  if (MDNS.begin("c3adblock")) { MDNS.addService("http", "tcp", 80); Serial.println("dashboard: http://c3adblock.local"); }

  if (strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0)
    Serial.println("[WARN] secrets.h still has placeholder WEB_PASS/OTA_PASS — those are public "
                    "(they're in the repo's example file). Set real values before trusting this "
                    "device on a network you don't fully control.");

  dnsServer.begin(DNS_PORT); upstreamCli.begin(0);
#if defined(ESP8266)
  web.collectHeaders(CSRF_HEADER);       // ESP8266's collectHeaders is variadic
#else
  { const char* hdrs[] = { CSRF_HEADER }; web.collectHeaders(hdrs, 1); }
#endif  // needed for requireAuth()'s CSRF check
  web.on("/", []() { if (!web.authenticate(WEB_USER, WEB_PASS)) { web.requestAuthentication(); return; } web.sendHeader("Cache-Control","no-store"); web.send_P(200, "text/html", PAGE); });
  web.on("/stats.json", handleStats);
  web.on("/ban", handleBan);
  web.on("/rename", HTTP_POST, handleRename);
  web.on("/checkdomain", handleDomainCheck);
  web.on("/querymode", HTTP_POST, [](){ if(!requireAuth()) return; String mode=web.arg("mode"); if(mode!="0" && mode!="1" && mode!="2") {web.send(400,"text/plain","invalid mode");return;} queryMode=mode.toInt(); queryCount=queryNext=0; memset(queryEvents,0,sizeof(queryEvents)); web.send(200,"text/plain","Query recording changed; history cleared"); });
  web.on("/devicebypass", HTTP_POST, [](){ if(!requireAuth())return; String ip=web.arg("ip"), key=web.arg("key"), on=web.arg("on"); if(on!="0"&&on!="1") {web.send(400,"text/plain","invalid mode");return;} for(int i=0;i<numClients;i++){Dev& c=clients[i];if(IPAddress(c.ip).toString()==ip && labelKey(c)==key && knownMac(c.mac)){c.bypass=on=="1";web.send(200,"text/plain",c.bypass?"Session bypass enabled":"Session bypass removed");return;}} web.send(409,"text/plain","Device identity unknown or changed; refresh"); });
  // Active diagnostics use the same validated UDP forwarding path, but do not alter user counters/cache.
  web.on("/testresolver", HTTP_POST, [](){
    if(!requireAuth())return; String which=web.arg("which");
    if(which!="primary" && which!="secondary"){web.send(400,"text/plain","invalid resolver");return;}
    if(which=="secondary" && !quad9FailoverEnabled()){web.send(409,"text/plain","Secondary unavailable in this mode");return;}
    IPAddress resolver=which=="secondary"?quad9Secondary:upstreamDns;
    if(!usableResolver(resolver)||resolver==WiFi.localIP()){web.send(409,"text/plain","Invalid or self resolver");return;}
    const uint8_t q[]={0,1,1,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    memcpy(originalQuery,q,sizeof(q)); uint32_t start=millis(); int n=forwardUpstream(sizeof(q),sizeof(q),resolver,1000);
    String out=resolver.toString(); out+=n>0?String(": reply in ")+String(millis()-start)+" ms, RCODE "+String(buf[3]&15):String(": no validated reply within timeout");
    web.send(200,"text/plain",out);
  });
  web.on("/config.json", HTTP_GET, [](){
    if(!requireAuth())return; web.sendHeader("Cache-Control","no-store");
    String j="{\"schema\":1,\"dnsMode\":\""+String(upstreamMode==UP_BUILTIN?"built-in":upstreamMode==UP_ROUTER?"router":"custom")+"\",\"dns\":\""+upstreamDns.toString()+"\",\"custom\":[";
    for(int i=0;i<numCustom;i++){if(i)j+=",";j+="\""+jesc(customDom[i])+"\"";}
    j+="],\"allow\":[";for(int i=0;i<numAllow;i++){if(i)j+=",";j+="\""+jesc(allowDom[i])+"\"";}
    j+="],\"labels\":[";for(int i=0;i<numLabels;i++){if(i)j+=",";j+="{\"key\":\""+String(deviceLabels[i].key)+"\",\"name\":\""+jesc(String(deviceLabels[i].name))+"\"}";}
    j+="],\"bannedIPs\":[";for(int i=0;i<numBanned;i++){if(i)j+=",";j+="\""+IPAddress(bannedIP[i]).toString()+"\"";}
    j+="]}";web.send(200,"application/json",j);
  });
  web.on("/restart", HTTP_POST, [](){ if(!requireAuth())return;web.send(200,"text/plain","Restarting");delay(250);ESP.restart(); });
  web.on("/recent", HTTP_POST, [](){ if(!requireAuth()) return; recentEnabled=web.arg("on")=="1"; recentCount=recentNext=0; memset(recentBlocks,0,sizeof(recentBlocks)); web.send(200,"text/plain",recentEnabled?"Recent blocks enabled":"Recent blocks disabled and cleared"); });
  web.on("/addblock", []() { if (!requireAuth()) return; if(!addCustom(web.arg("d"))) { web.send(400,"text/plain","invalid, duplicate or full"); return; } web.send(200, "text/plain", "ok"); });
  web.on("/unblock", []() { if (!requireAuth()) return; removeCustom(web.arg("d")); web.send(200, "text/plain", "ok"); });
  web.on("/addallow", [](){
    if(!requireAuth()) return;
    String d=web.arg("d");
    if(!normalizeRule(d)||numAllow>=MAX_ALLOW) { web.send(400,"text/plain","invalid domain or list full"); return; }
    for(int i=0;i<numAllow;++i) if(allowDom[i]==d) { web.send(400,"text/plain","already allowed"); return; }
    allowDom[numAllow++]=d;
    if(!saveAllow()) { allowDom[--numAllow]=""; web.send(500,"text/plain","save failed"); return; }
    web.send(200,"text/plain","ok");
  });
  web.on("/unallow", [](){
    if(!requireAuth()) return;
    String d=web.arg("d");
    for(int i=0;i<numAllow;++i) if(allowDom[i]==d) {
      String old=allowDom[i];
      for(int j=i;j<numAllow-1;++j) allowDom[j]=allowDom[j+1];
      allowDom[--numAllow]="";
      if(!saveAllow()) { for(int j=numAllow;j>i;--j) allowDom[j]=allowDom[j-1]; allowDom[i]=old; numAllow++; web.send(500,"text/plain","save failed"); return; }
      break;
    }
    web.send(200,"text/plain","ok");
  });
  web.on("/pause", []() {                    // /pause?s=300  (0 or absent = indefinite)
    if (!requireAuth()) return;
    long s = web.hasArg("s") ? web.arg("s").toInt() : 0;
    blockingOn = false; resumeAt = (s > 0) ? millis() + (uint32_t)s * 1000UL : 0;
    web.send(200, "text/plain", "paused");
  });
  web.on("/resume", []() { if (!requireAuth()) return; blockingOn = true; resumeAt = 0; web.send(200, "text/plain", "resumed"); });
  web.on("/forgetwifi", []() { if (!requireAuth()) return; web.send(200, "text/plain", "cleared — rebooting into setup portal");
    prefs.begin("wifi", false); prefs.clear(); prefs.end(); delay(500); ESP.restart(); });
  web.on("/upload", HTTP_POST, handleUploadDone, handleUpload);      // blocklist OTA (auth inside handleUpload)
  web.on("/update", HTTP_POST, handleFwUpdateDone, handleFwUpload);  // firmware OTA (auth inside handleFwUpload)
  web.on("/fetchnow", []() { if (!requireAuth()) return; fetchBlocklist(updateUrl); web.send(200, "text/plain", updateStatus); });
  web.on("/setupdate", []() {
    if (!requireAuth()) return;
    if (web.hasArg("u") && web.arg("u").length()) { web.send(400,"text/plain","remote updates disabled in this preview"); return; }
    updateUrl="";
    if (web.hasArg("h")) { updateIntervalH = web.arg("h").toInt(); if (updateIntervalH < 1) updateIntervalH = 1; }
    saveUpdateCfg(); web.send(200, "text/plain", "ok");
  });
  web.on("/setdns", []() {               // /setdns?ip=x.x.x.x | ?router=1 | ?reset=1 (built-in)
    if (!requireAuth()) return;
    if (web.hasArg("reset")) upstreamMode = UP_BUILTIN;
    else if (web.hasArg("router")) upstreamMode = UP_ROUTER;
    else {
      IPAddress v;
      if (!v.fromString(web.arg("ip"))) { web.send(400, "text/plain", "not an IPv4 address"); return; }
      if (!usableResolver(v)) { web.send(400, "text/plain", "0.0.0.0 / broadcast is not a resolver"); return; }
      if (v == WiFi.localIP()) { web.send(400, "text/plain", "that is this device; pick another resolver"); return; }
      upstreamSaved = v; upstreamMode = UP_CUSTOM;
    }
    upstreamSave(); upstreamApply();
    Serial.printf("[dns] upstream -> %s (%s)\n", upstreamDns.toString().c_str(), upstreamSource);
    web.send(200, "text/plain", upstreamDns.toString());
  });
  web.begin();
  ArduinoOTA.setHostname("c3adblock");   // pio run -t upload --upload-port c3adblock.local
  ArduinoOTA.setPassword(OTA_PASS);      // network OTA was unauthenticated upstream
  ArduinoOTA.begin();
  Serial.println("DNS :53 + dashboard :80 + OTA up");
}

void loop() {
  static bool wasConnected=true;
  bool connected=WiFi.status()==WL_CONNECTED;
  if(connected && !wasConnected){wifiReconnects++; upstreamApply();}
  wasConnected=connected;
  ArduinoOTA.handle();
  web.handleClient();
  bool busy = handleDns();
  if (!blockingOn && resumeAt && (int32_t)(millis() - resumeAt) >= 0) { blockingOn = true; resumeAt = 0; }
  if (false && updateUrl.length()) {      // disabled until authenticated update support
    uint32_t now = millis();
    if (lastCheckMs == 0) lastCheckMs = now;   // skip an immediate fetch on boot
    else if (now - lastCheckMs >= updateIntervalH * 3600000UL) { lastCheckMs = now; fetchBlocklist(updateUrl); }
  }
  if (!busy) delay(1);   // sleep only when idle: full speed under load, cool when quiet
}
