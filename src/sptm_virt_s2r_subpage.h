/* SPDX-License-Identifier: MIT */

#ifndef SPTM_VIRT_S2R_SUBPAGE_H
#define SPTM_VIRT_S2R_SUBPAGE_H

#include "types.h"

/* Supply the complete translated guard inventory, including any exclave
 * watchdog. Never truncate the count. Only the known J516C layout qualifies. */
struct s2r_subpage_range {
    u64 base, size;
};

struct s2r_subpage_map {
    struct s2r_subpage_range pmgr;          /* PMGR reg[1] */
    const struct s2r_subpage_range *guards; /* wdt reg order, then other guards */
    size_t count;
};

/* One decoded operation. Pin both IPAs before dispatch. next_page must be
 * zero unless the access crosses a 4 KiB boundary, then it is the separately
 * translated base of the second page. bytes is the full width, not log2. */
struct s2r_subpage_access {
    u64 ipa, next_page;
    unsigned bytes;
    bool write;
};

enum s2r_subpage_owner {
    S2R_SUBPAGE_REFUSE,
    S2R_SUBPAGE_WDT,
    S2R_SUBPAGE_PMGR,
};

enum s2r_subpage_owner s2r_subpage_classify(const struct s2r_subpage_map *map,
                                            struct s2r_subpage_access access);

/* Dispatch the entire operation once. The guard must withhold unsupported
 * widths and never disarm the watchdog. The observer must retain strict
 * capture checks. A false result is terminal, including callback failure. */
typedef bool (*s2r_subpage_handler)(void *ctx, const struct s2r_subpage_access *access);
bool s2r_subpage_dispatch(const struct s2r_subpage_map *map, struct s2r_subpage_access access,
                          s2r_subpage_handler guard, s2r_subpage_handler observe, void *ctx);

#endif
