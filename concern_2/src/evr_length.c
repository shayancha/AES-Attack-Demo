// evr_length.c — Reviewer-2 length-vs-reliability curve (extends concern B).
//
// Replays PREFIXES of the fixed, EVr-optimized prime sequences at a range of
// attacker-access lengths and measures eviction rate (EVr) at each length.
// Pure replay — no retraining. This turns concern B's two-point comparison
// (CacheBlitz 20 accesses, PrimeTime 80 accesses) into full EVr-vs-length
// curves, directly answering "how much reliability does each extra access
// buy, and how long must each method be to reach a target EVr?".
//
// Each prefix is [victim load (0 R2)] -> first L attacker primes (R1...) ->
// [victim reload (0 R2)]. Eviction SUCCESS = final reload MISSES the LLC.
//
// ONE eviction set is built per seed and SHARED by every (method,length)
// cell, so the whole length matrix is measured under identical geometry; the
// cells are visited in randomized order each trial for drift control.
//
// Usage: ./evr_length <cb.txt> <pt.txt> <sweep.txt> <n> <trials> <out.csv> [seed]
// CSV rows: trial,method,prefix_len,evicted,final_latency,total_cycles
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/socket.h>

#include "configuration.h"
#include "utils/memory_utils.h"
#include "utils/misc_utils.h"
#include "utils/cache_utils.h"
#include "utils/colors.h"
#include "evsets/list/list_utils.h"
#include "evsets/ps_evset.h"

volatile uint64_t *shared_mem;
volatile uint64_t *synchronization;
volatile uint64_t *synchronization_params;
uint64_t          *evict_mem;

void configure_thresholds(uint64_t, int*, int*, int*, int*);

static void helper_loop(void) {
  #define FENCE asm volatile("mfence\n\tlfence\n\t")
  set_core(VICTIM_CORE, "Helper (calibration)");
  while (1) {
    if (*synchronization == (uint64_t)-1) break;
    if (*synchronization == 99) { *synchronization = 0; break; }
    if (*synchronization == 1) { memread((void *)*synchronization_params); FENCE; *synchronization = 0; }
  }
  exit(EXIT_SUCCESS);
}

typedef struct { int32_t idx; int32_t is_flush; int32_t quit; int32_t reset_all; } victim_req_t;
typedef struct { int32_t latency; int32_t hit; int32_t cache_level; } victim_resp_t;
static int xread(int fd,void*b,size_t n){char*p=b;size_t g=0;while(g<n){ssize_t r=read(fd,p+g,n-g);if(r<=0)return -1;g+=(size_t)r;}return 0;}
static int xwrite(int fd,const void*b,size_t n){const char*p=b;size_t s=0;while(s<n){ssize_t w=write(fd,p+s,n-s);if(w<=0)return -1;s+=(size_t)w;}return 0;}

static void victim_loop(int sock, uint64_t *r2, int r2_len, int thr_llc, int thr_det) {
  set_core(VICTIM_CORE, "Victim (R2)");
  victim_req_t req;
  while (xread(sock,&req,sizeof(req))==0) {
    if (req.quit) break;
    victim_resp_t resp={0};
    if (req.reset_all){ for(int i=0;i<r2_len;i++) flush((void*)r2[i]); xwrite(sock,&resp,sizeof(resp)); continue; }
    if (req.idx<0||req.idx>=r2_len){ resp.latency=-1;resp.cache_level=-1; xwrite(sock,&resp,sizeof(resp)); continue; }
    void*addr=(void*)r2[req.idx];
    if (req.is_flush){ flush(addr); resp.latency=0;resp.hit=0;resp.cache_level=-1; }
    else { int lat=time_mread(addr); resp.latency=lat;
      if(lat<thr_llc){resp.hit=1;resp.cache_level=0;} else if(lat<thr_det){resp.hit=0;resp.cache_level=1;} else {resp.hit=0;resp.cache_level=2;} }
    xwrite(sock,&resp,sizeof(resp));
  }
  close(sock); exit(EXIT_SUCCESS);
}
static victim_resp_t victim_request(int sock,int idx,int is_flush){victim_req_t q={.idx=idx,.is_flush=is_flush};victim_resp_t r={0};if(xwrite(sock,&q,sizeof(q))||xread(sock,&r,sizeof(r))){r.latency=-1;r.hit=0;r.cache_level=-1;}return r;}
static void victim_reset(int sock){victim_req_t q={.reset_all=1};victim_resp_t r={0};xwrite(sock,&q,sizeof(q));xread(sock,&r,sizeof(r));}
static void victim_quit(int sock){victim_req_t q={.quit=1};xwrite(sock,&q,sizeof(q));}

// Extract the ordered list of attacker prime indices (R1 entries) from a
// sequence file; victim R2 entries are the bracket and are dropped here.
static int load_primes(const char *fn, int *primes, int maxp) {
  FILE *f=fopen(fn,"r"); if(!f){perror(fn);return -1;}
  int k=0; char line[64];
  while (fgets(line,sizeof(line),f)) {
    if (line[0]=='\n') continue;
    char t1[8],t2[8],t3[8]; int n=sscanf(line,"%7s %7s %7s",t1,t2,t3);
    int idx, is_r1;
    if (n==3 && strcmp(t1,"FLUSH")==0){ idx=atoi(t2); is_r1=(strcmp(t3,"R1")==0); }
    else if (n==2){ idx=atoi(t1); is_r1=(strcmp(t2,"R1")==0); }
    else continue;
    if (is_r1 && k<maxp) primes[k++]=idx;
  }
  fclose(f); return k;
}

// Run one prefix of `len` primes: cold start, prime, then victim reload test.
static int run_prefix(int *primes, int len, uint64_t *r1, int r1_len, int victim_sock,
                      int thr_llc, int *final_lat, long long *cyc) {
  for (int i=0;i<r1_len;i++) flush((void*)r1[i]);
  victim_reset(victim_sock);
  // victim initial load (fills target line)
  victim_request(victim_sock, 0, 0);
  long long total=0; int last_lat=-1, last_hit=1;
  for (int i=0;i<len;i++) {
    int ri=primes[i]; if (ri>=r1_len) ri=0;   // scope sentinel -> line 0 (as in concern B/F)
    int lat=time_mread((void*)r1[ri]); total+=lat;
  }
  // victim reload: MISS => evicted
  victim_resp_t rr=victim_request(victim_sock, 0, 0);
  last_lat=rr.latency; last_hit=rr.hit; total+=rr.latency;
  *final_lat=last_lat; *cyc=total;
  return !last_hit;
}

int main(int argc, char *argv[]) {
  if (argc<7){fprintf(stderr,"Usage: %s <cb> <pt> <sweep> <n> <trials> <out.csv> [seed]\n",argv[0]);return 1;}
  const char *fCB=argv[1],*fPT=argv[2],*fSW=argv[3];
  int n=atoi(argv[4]), trials=atoi(argv[5]);
  const char *out_path=argv[6];
  unsigned seed=(argc>7)?(unsigned)strtoul(argv[7],NULL,10):(unsigned)time(NULL);
  if(n<=0||trials<=0){fprintf(stderr,"n,trials>0\n");return 1;}

  int cb[256],pt[256],sw[256];
  int nCB=load_primes(fCB,cb,256), nPT=load_primes(fPT,pt,256), nSW=load_primes(fSW,sw,256);
  if(nCB<0||nPT<0||nSW<0) return 1;
  fprintf(stderr,"primes: CacheBlitz=%d PrimeTime=%d Sweep=%d\n",nCB,nPT,nSW);

  // Build the (method,length) cell matrix. Lengths: every method swept 1..full
  // on a grid; dedup'd per method.
  typedef struct { const char *name; int *primes; int len; } cell_t;
  cell_t cells[1024]; int ncell=0;
  // CacheBlitz grid
  for (int L=2; L<=nCB; L+=2) cells[ncell++]=(cell_t){"cacheblitz",cb,L};
  // Sweep grid
  for (int L=2; L<=nSW; L+=2) cells[ncell++]=(cell_t){"sweep",sw,L};
  // PrimeTime grid (coarser past 20)
  for (int L=2; L<=20; L+=2) cells[ncell++]=(cell_t){"primetime",pt,L};
  for (int L=24; L<=nPT; L+=8) cells[ncell++]=(cell_t){"primetime",pt,L};
  if (nPT%8!=0 && cells[ncell-1].len!=nPT) cells[ncell++]=(cell_t){"primetime",pt,nPT};
  fprintf(stderr,"matrix: %d (method,length) cells\n",ncell);

  if (mem_map_shared((uint64_t**)&shared_mem,SHARED_MEM_SIZE,HUGE_PAGES_AVAILABLE)!=0){return 1;}
  if (mem_map_shared(&evict_mem,EVICT_LLC_SIZE,HUGE_PAGES_AVAILABLE)!=0){return 1;}
  if (var_map_shared(&synchronization)!=0||var_map_shared(&synchronization_params)!=0){return 1;}
  *synchronization=0;*synchronization_params=0;

  pid_t helper_pid=fork(); if(helper_pid==0) helper_loop();
  set_core(ATTACKER_CORE,"Attacker (R1)");
  uint64_t target_addr=(uint64_t)&shared_mem[(seed%1000)*8];
  int thrL1,thrLLC,thrRAM,thrDET;
  configure_thresholds(target_addr,&thrL1,&thrLLC,&thrRAM,&thrDET);
  (void)thrL1;(void)thrRAM;
  fprintf(stderr,"Thresholds: L1=%d LLC=%d RAM=%d DET=%d\n",thrL1,thrLLC,thrRAM,thrDET);
  *synchronization=99; while(*synchronization==99); waitpid(helper_pid,NULL,0);

  int r1_len=0; uint64_t *r1=NULL;
  for (int a=0;a<2000&&!r1;a++){ Elem*ev=NULL;
#if PREMAP_PAGES==1
    ps_evset_premap(evict_mem);
#endif
    if(PS_SUCCESS==ps_evset(&ev,(char*)target_addr,n,evict_mem,HUGE_PAGES_AVAILABLE,thrDET)){r1_len=list_length(ev);r1=malloc(r1_len*sizeof(uint64_t));list_to_array(ev,r1);} }
  if(!r1){fprintf(stderr,"evset build failed\n");return 1;}
  fprintf(stderr,"eviction set: %d lines\n",r1_len);

  uint64_t r2single[1]={target_addr}; int r2_len=1;
  int sv[2]; if(socketpair(AF_UNIX,SOCK_STREAM,0,sv)){perror("socketpair");return 1;}
  pid_t vpid=fork(); if(vpid<0){perror("fork");return 1;}
  if(vpid==0){ close(sv[0]); victim_loop(sv[1],r2single,r2_len,thrLLC,thrDET); }
  close(sv[1]);

  FILE *out=fopen(out_path,"w"); if(!out){perror(out_path);return 1;}
  fprintf(out,"trial,method,prefix_len,evicted,final_latency,total_cycles\n");
  srand(seed);
  int *order=malloc(ncell*sizeof(int)); for(int i=0;i<ncell;i++) order[i]=i;
  for (int t=0;t<trials;t++){
    // Fisher-Yates shuffle the cell order each trial (drift control).
    for (int i=ncell-1;i>0;i--){ int j=rand()%(i+1); int tmp=order[i];order[i]=order[j];order[j]=tmp; }
    for (int c=0;c<ncell;c++){
      cell_t *cl=&cells[order[c]];
      int flat; long long cyc;
      int ev=run_prefix(cl->primes,cl->len,r1,r1_len,sv[0],thrLLC,&flat,&cyc);
      fprintf(out,"%d,%s,%d,%d,%d,%lld\n",t,cl->name,cl->len,ev,flat,cyc);
    }
  }
  fclose(out); free(order);
  victim_quit(sv[0]); close(sv[0]); waitpid(vpid,NULL,0);
  free(r1);
  fprintf(stderr,"DONE seed %u -> %s\n",seed,out_path);
  return 0;
}
