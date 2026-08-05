#pragma once
// Reuse CacheControl's own configuration.h verbatim as the single source of
// truth for cache geometry / eviction-set-construction parameters. This
// matters because CacheControl's evsets/evset_construct.c has a hardcoded
// #include "../configuration.h" that this demo cannot redirect -- so any
// config used here MUST match that file exactly, or eviction sets built by
// ps_evset() (tuned via CacheControl's constants) and geometry assumptions
// made in attack.c (e.g. LLC_WAYS, SET_INDEX macros) would silently
// diverge. Including the real file instead of a hand-copied duplicate
// makes that divergence impossible.
#include "/CacheControl/configuration.h"
