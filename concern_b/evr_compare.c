// evr_compare.c — matched-objective EVr comparison for reviewer concern B.
//
// Replays two attacker prime sequences (e.g. CacheBlitz cb_1.txt and the
// Prime+Probe PrimeTime pt_1.txt, both EVr-only) against the SAME victim
// line, sharing ONE threshold calibration and ONE eviction set, with the
// two methods INTERLEAVED trial-by-trial in randomized order. This gives a
// matched eviction-rate (EVr) comparison under identical success conditions
// and timing wrapper, controlling for temporal drift.
//
// Each sequence is [victim load (0 R2)] -> attacker prime (R1...) ->
// [victim reload (0 R2)]. Eviction SUCCESS for a trial = the final victim
// reload is a MISS (the attacker's prime evicted the victim's line from the
// inclusive LLC, hence from the victim's private caches too).
//
// Every trial starts from a cold/flushed state: R1 flushed locally and the
// whole R2 pool flushed in the victim process before the sequence runs, so
// the leading victim load is a fresh fill and the trailing reload is the
// clean eviction test.
//
// Usage: ./evr_compare <seqA.txt> <seqB.txt> <n> <trials> <out.csv> [seed]
// Output CSV rows: trial,method,seq_len,evicted,final_latency,total_cycles
//   method = basename of the sequence file that ran that trial.
//
// Based on main.c; victim IPC / calibration machinery unchanged.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <libgen.h>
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

volatile uint64_t *shared_mem;
volatile uint64_t *synchronization;
volatile uint64_t *synchronization_params;
uint64_t          *evict_mem;

void configure_thresholds(uint64_t, int*, int*, int*, int*);
int  build_agent_addrs(uint64_t target_addr, int n,
                       uint64_t **r1_out, uint64_t **r2_out,
                       int thrL1, int thrLLC, int thrRAM, int thrDET);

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

typedef struct { int agent; int addr_idx; int is_flush; } access_t;
typedef struct { int latency; int hit; int cache_level; int has_output; } access_result_t;
typedef struct { int32_t idx; int32_t is_flush; int32_t quit; int32_t reset_all; } victim_req_t;
typedef struct { int32_t latency; int32_t hit; int32_t cache_level; } victim_resp_t;

static int xread(int fd, void *buf, size_t len){char*p=buf;size_t g=0;while(g<len){ssize_t r=read(fd,p+g,len-g);if(r<=0)return -1;g+=(size_t)r;}return 0;}
static int xwrite(int fd,const void*buf,size_t len){const char*p=buf;size_t s=0;while(s<len){ssize_t w=write(fd,p+s,len-s);if(w<=0)return -1;s+=(size_t)w;}return 0;}

static void victim_loop(int sock, uint64_t *r2, int r2_len, int thr_llc, int thr_det) {
  set_core(VICTIM_CORE, "Victim (R2)");
  victim_req_t req;
  while (xread(sock, &req, sizeof(req)) == 0) {
    if (req.quit) break;
    victim_resp_t resp = {0};
    if (req.reset_all) { for (int i=0;i<r2_len;i++) flush((void*)r2[i]); xwrite(sock,&resp,sizeof(resp)); continue; }
    if (req.idx < 0 || req.idx >= r2_len) { resp.latency=-1; resp.cache_level=-1; xwrite(sock,&resp,sizeof(resp)); continue; }
    void *addr = (void*)r2[req.idx];
    if (req.is_flush) { flush(addr); resp.latency=0; resp.hit=0; resp.cache_level=-1; }
    else {
      int lat = time_mread(addr); resp.latency = lat;
      if (lat < thr_llc) { resp.hit=1; resp.cache_level=0; }
      else if (lat < thr_det) { resp.hit=0; resp.cache_level=1; }
      else { resp.hit=0; resp.cache_level=2; }
    }
    xwrite(sock, &resp, sizeof(resp));
  }
  close(sock); exit(EXIT_SUCCESS);
}
static victim_resp_t victim_request(int sock,int idx,int is_flush){victim_req_t req={.idx=idx,.is_flush=is_flush,.quit=0,.reset_all=0};victim_resp_t resp={0};if(xwrite(sock,&req,sizeof(req))!=0||xread(sock,&resp,sizeof(resp))!=0){fprintf(stderr,"victim IPC failed\n");resp.latency=-1;resp.cache_level=-1;}return resp;}
static void victim_reset(int sock){victim_req_t req={.idx=0,.is_flush=0,.quit=0,.reset_all=1};victim_resp_t resp={0};xwrite(sock,&req,sizeof(req));xread(sock,&resp,sizeof(resp));}
static void victim_quit(int sock){victim_req_t req={.idx=0,.is_flush=0,.quit=1,.reset_all=0};xwrite(sock,&req,sizeof(req));}

static access_t *parse_sequence(const char *filename, int *seq_len_out) {
  FILE *f = fopen(filename, "r"); if (!f) { perror(filename); return NULL; }
  int lines = 0; char buf[64];
  while (fgets(buf,sizeof(buf),f)) if (buf[0]!='\n') lines++;
  rewind(f);
  access_t *seq = malloc(lines*sizeof(access_t)); if(!seq){fclose(f);return NULL;}
  int i=0; char line[64];
  while (i<lines && fgets(line,sizeof(line),f)) {
    if (line[0]=='\n') continue;
    char t1[8],t2[8],t3[8]; int n=sscanf(line,"%7s %7s %7s",t1,t2,t3);
    if (n==3 && strcmp(t1,"FLUSH")==0){seq[i].is_flush=1;seq[i].addr_idx=atoi(t2);seq[i].agent=(strcmp(t3,"R1")==0)?0:1;i++;}
    else if (n==2){seq[i].is_flush=0;seq[i].addr_idx=atoi(t1);seq[i].agent=(strcmp(t2,"R1")==0)?0:1;i++;}
  }
  fclose(f); *seq_len_out = i; return seq;
}

// Run one trial of `seq`; cold start (flush R1 + reset victim pool first).
// Returns eviction result via out-params. evicted=1 iff final victim access missed.
static void run_trial(access_t *seq, int seq_len, uint64_t *r1, int r1_len, int victim_sock,
                      int thr_llc, int thr_det, int *evicted, int *final_lat, long long *total_cycles) {
  for (int i=0;i<r1_len;i++) flush((void*)r1[i]);
  victim_reset(victim_sock);
  long long total = 0; int last_lat = -1, last_hit = 1;
  for (int i=0;i<seq_len;i++) {
    if (seq[i].agent == 0) {
      // Map any attacker index >= r1_len (e.g. PrimeTime's scope sentinel
      // "20") onto attacker line 0, matching the concern-F AES harness
      // (PRIME_SEQ_S0 -> evset[0]); never touch the victim line directly.
      int ri = seq[i].addr_idx; if (ri >= r1_len) ri = 0;
      void *addr = (void*)r1[ri];
      if (seq[i].is_flush) { flush(addr); }
      else { int lat=time_mread(addr); total+=lat; last_lat=lat; last_hit=(lat<thr_llc); }
    } else {
      victim_resp_t resp = victim_request(victim_sock, seq[i].addr_idx, seq[i].is_flush);
      if (!seq[i].is_flush) { total+=resp.latency; last_lat=resp.latency; last_hit=resp.hit; }
    }
  }
  *evicted = !last_hit;          // final access is the victim reload
  *final_lat = last_lat;
  *total_cycles = total;
}

int main(int argc, char *argv[]) {
  if (argc < 6) { fprintf(stderr,"Usage: %s <seqA> <seqB> <n> <trials> <out.csv> [seed]\n", argv[0]); return 1; }
  const char *fA=argv[1], *fB=argv[2];
  int n=atoi(argv[3]), trials=atoi(argv[4]);
  const char *out_path=argv[5];
  unsigned seed = (argc>6)?(unsigned)strtoul(argv[6],NULL,10):(unsigned)time(NULL);
  if (n<=0||trials<=0){fprintf(stderr,"n and trials must be > 0\n");return 1;}

  int lenA=0, lenB=0;
  access_t *seqA=parse_sequence(fA,&lenA), *seqB=parse_sequence(fB,&lenB);
  if(!seqA||!seqB){fprintf(stderr,"parse failed\n");return 1;}
  // method labels = basenames
  char nameA[64],nameB[64]; { char a[256],b[256]; strncpy(a,fA,255);a[255]=0;strncpy(b,fB,255);b[255]=0;
    strncpy(nameA,basename(a),63);nameA[63]=0; strncpy(nameB,basename(b),63);nameB[63]=0; }

  if (mem_map_shared((uint64_t**)&shared_mem,SHARED_MEM_SIZE,HUGE_PAGES_AVAILABLE)!=0){fprintf(stderr,"map shared_mem\n");return 1;}
  if (mem_map_shared(&evict_mem,EVICT_LLC_SIZE,HUGE_PAGES_AVAILABLE)!=0){fprintf(stderr,"map evict_mem\n");return 1;}
  if (var_map_shared(&synchronization)!=0||var_map_shared(&synchronization_params)!=0){fprintf(stderr,"map sync\n");return 1;}
  *synchronization=0; *synchronization_params=0;

  pid_t helper_pid=fork(); if(helper_pid==0) helper_loop();
  set_core(ATTACKER_CORE,"Attacker (R1)");
  // Target victim line depends on the seed, so each independent run targets a
  // different line/cache set and builds an independently-constructed eviction
  // set (reviewer: "independently constructed eviction sets").
  uint64_t target_addr=(uint64_t)&shared_mem[(seed % 1000) * 8];
  int thrL1,thrLLC,thrRAM,thrDET;
  configure_thresholds(target_addr,&thrL1,&thrLLC,&thrRAM,&thrDET);
  fprintf(stderr,"Thresholds: L1=%d LLC=%d RAM=%d DET=%d\n",thrL1,thrLLC,thrRAM,thrDET);
  *synchronization=99; while(*synchronization==99); waitpid(helper_pid,NULL,0);

  // Attacker eviction set = ps_evset(target) with n congruent lines. This is
  // the AES-proven configuration (concern F): the victim accesses the exact
  // target address the eviction set was built FOR, so the attacker's prime
  // reliably evicts it from the inclusive LLC (hence from the victim's L1).
  // r1 = attacker prime lines; the victim's monitored line is target_addr.
  // Build once, shared by both methods for all trials; retry on transient
  // ps_evset failure (bursty cache noise), as in the concern-F harness.
  (void)thrL1; (void)thrRAM;
  int r1_len=0; uint64_t *r1=NULL;
  for (int attempt=0; attempt<2000 && !r1; attempt++) {
    Elem *ev=NULL;
#if PREMAP_PAGES == 1
    ps_evset_premap(evict_mem);
#endif
    if (PS_SUCCESS==ps_evset(&ev,(char*)target_addr,n,evict_mem,HUGE_PAGES_AVAILABLE,thrDET)) {
      r1_len=list_length(ev);
      r1=malloc(r1_len*sizeof(uint64_t));
      list_to_array(ev,r1);
    }
  }
  if(!r1){fprintf(stderr,"Failed to build eviction set\n");return 1;}
  fprintf(stderr,"Attacker eviction set: %d lines (target victim line)\n", r1_len);
  // Victim's single monitored line = the target address itself, reached via
  // the pre-fork MAP_SHARED shared_mem mapping (same physical page in both
  // processes). Sequences' R2 accesses are all index 0 -> this line.
  uint64_t r2single[1] = { target_addr };
  int r2_len = 1;

  int sv[2]; if(socketpair(AF_UNIX,SOCK_STREAM,0,sv)!=0){perror("socketpair");return 1;}
  pid_t victim_pid=fork(); if(victim_pid<0){perror("fork");return 1;}
  if(victim_pid==0){ close(sv[0]); victim_loop(sv[1],r2single,r2_len,thrLLC,thrDET); }
  close(sv[1]);

  FILE *out=fopen(out_path,"w"); if(!out){perror(out_path);return 1;}
  fprintf(out,"trial,method,seq_len,evicted,final_latency,total_cycles\n");
  srand(seed);
  fprintf(stderr,"Interleaved EVr: %s(len %d) vs %s(len %d), %d trials each, seed %u\n",
          nameA,lenA,nameB,lenB,trials,seed);

  long long evA=0, evB=0;
  for (int t=0; t<trials; t++) {
    // Each trial runs BOTH methods exactly once, in randomized order, so the
    // two are interleaved tightly in time (drift control) with equal counts.
    int a_first = (rand() & 1);
    for (int slot=0; slot<2; slot++) {
      int useA = (slot==0) ? a_first : !a_first;
      access_t *seq = useA?seqA:seqB; int len = useA?lenA:lenB;
      const char *nm = useA?nameA:nameB;
      int evicted, flat; long long cyc;
      run_trial(seq,len,r1,r1_len,sv[0],thrLLC,thrDET,&evicted,&flat,&cyc);
      fprintf(out,"%d,%s,%d,%d,%d,%lld\n",t,nm,len,evicted,flat,cyc);
      if (useA) evA+=evicted; else evB+=evicted;
    }
  }
  fclose(out);
  fprintf(stderr,"EVr %s = %.3f (%lld/%d)\nEVr %s = %.3f (%lld/%d)\n",
          nameA,(double)evA/trials,evA,trials, nameB,(double)evB/trials,evB,trials);

  victim_quit(sv[0]); close(sv[0]); waitpid(victim_pid,NULL,0);
  free(r1); free(seqA); free(seqB);
  return 0;
}
