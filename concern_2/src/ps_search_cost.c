// ps_search_cost.c — Reviewer-2 search-cost measurement for the PrimeTime /
// Prime+Scope side. The "search" PrimeTime performs to obtain its attack
// primitive is eviction-set CONSTRUCTION: ps_evset() probes a pool of
// candidate congruent lines, timing the victim after each, until it has a
// minimal set that reliably evicts the target (extend + reduce). No RL.
//
// We run that search R independent times (fresh target line / independently
// constructed eviction set each time, matching the concern-B harness) and
// record, per build: candidate probes (timed victim reads while testing
// guesses), verification evaluations (ps_evset_test timed reads), the number
// of lines found, and wall-clock. This is the apples-to-apples counterpart to
// CacheBlitz's RL training cost (env queries + wall-clock).
//
// Usage: ./ps_search_cost <n_lines> <runs> <out.csv> [base_seed]
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>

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

// search-cost counters, defined in ps_evset_inc_counted.c
extern unsigned long g_cand_probes, g_evtest_calls, g_evtest_reads, g_adds;
void ps_cost_reset(void);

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

int main(int argc, char *argv[]) {
  if (argc < 4) { fprintf(stderr,"Usage: %s <n_lines> <runs> <out.csv> [base_seed]\n",argv[0]); return 1; }
  int n = atoi(argv[1]);
  int runs = atoi(argv[2]);
  const char *out_path = argv[3];
  unsigned base_seed = (argc>4)?(unsigned)strtoul(argv[4],NULL,10):30000u;
  if (n<=0||runs<=0){fprintf(stderr,"n and runs must be > 0\n");return 1;}

  if (mem_map_shared((uint64_t**)&shared_mem,SHARED_MEM_SIZE,HUGE_PAGES_AVAILABLE)!=0){fprintf(stderr,"map shared_mem\n");return 1;}
  if (mem_map_shared(&evict_mem,EVICT_LLC_SIZE,HUGE_PAGES_AVAILABLE)!=0){fprintf(stderr,"map evict_mem\n");return 1;}
  if (var_map_shared(&synchronization)!=0||var_map_shared(&synchronization_params)!=0){fprintf(stderr,"map sync\n");return 1;}
  *synchronization=0; *synchronization_params=0;

  pid_t helper_pid=fork(); if(helper_pid==0) helper_loop();
  set_core(ATTACKER_CORE,"Attacker (search)");

  // One calibration shared by all builds (as in evr_compare: one calibration
  // per process); target for calibration is line 0.
  uint64_t calib_addr=(uint64_t)&shared_mem[0];
  int thrL1,thrLLC,thrRAM,thrDET;
  configure_thresholds(calib_addr,&thrL1,&thrLLC,&thrRAM,&thrDET);
  (void)thrL1;(void)thrLLC;(void)thrRAM;
  fprintf(stderr,"Thresholds: L1=%d LLC=%d RAM=%d DET=%d\n",thrL1,thrLLC,thrRAM,thrDET);
  *synchronization=99; while(*synchronization==99); waitpid(helper_pid,NULL,0);

  FILE *out=fopen(out_path,"w"); if(!out){perror(out_path);return 1;}
  fprintf(out,"run,seed,ok,n_found,cand_probes,evtest_calls,evtest_reads,total_evals,seconds\n");

  unsigned long sum_cand=0,sum_eval=0; double sum_s=0; int ok_runs=0;
  for (int r=0; r<runs; r++) {
    unsigned seed = base_seed + r*101;
    srand(seed);
    // Fresh target line per run -> independently constructed eviction set,
    // different LLC set each time (matches concern-B's per-run target).
    uint64_t target_addr=(uint64_t)&shared_mem[(seed % 1000) * 8];
    Elem *ev=NULL; int rc=0, n_found=0;
    ps_cost_reset();
    struct timespec t0,t1; clock_gettime(CLOCK_MONOTONIC,&t0);
    // Retry transient construction failure exactly like the deploy harness,
    // but the counters accumulate ALL probes across attempts (true search cost).
    int attempts=0;
    for (; attempts<2000 && rc!=PS_SUCCESS; attempts++) {
#if PREMAP_PAGES == 1
      ps_evset_premap(evict_mem);
#endif
      ev=NULL;
      rc=ps_evset(&ev,(char*)target_addr,n,evict_mem,HUGE_PAGES_AVAILABLE,thrDET);
    }
    clock_gettime(CLOCK_MONOTONIC,&t1);
    double secs=time_diff_ms(t0,t1)/1000.0;
    int ok=(rc==PS_SUCCESS);
    if (ok){ n_found=list_length(ev); ok_runs++; }
    unsigned long total_evals=g_cand_probes+g_evtest_reads;
    fprintf(out,"%d,%u,%d,%d,%lu,%lu,%lu,%lu,%.6f\n",
            r,seed,ok,n_found,g_cand_probes,g_evtest_calls,g_evtest_reads,total_evals,secs);
    fflush(out);
    if (ok){ sum_cand+=g_cand_probes; sum_eval+=total_evals; sum_s+=secs; }
    fprintf(stderr,"run %02d seed %u ok=%d found=%d cand=%lu evtest_calls=%lu evtest_reads=%lu total_evals=%lu %.3fs (attempts=%d)\n",
            r,seed,ok,n_found,g_cand_probes,g_evtest_calls,g_evtest_reads,total_evals,secs,attempts);
  }
  fclose(out);
  if (ok_runs)
    fprintf(stderr,"\nMEAN over %d ok builds: cand_probes=%.1f total_evals=%.1f wall=%.4fs\n",
            ok_runs,(double)sum_cand/ok_runs,(double)sum_eval/ok_runs,sum_s/ok_runs);
  return 0;
}
