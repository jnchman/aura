/* SPDX-License-Identifier: MIT */

#include "sptm_virt_s2r_subpage.h"

/* J516C PMGR reg[1] contains the complete primary aperture and four
 * individual watchdog words. Other banks (including the timer) are out
 * of scope. Match every entry before using the immutable intervals. */
#define PMGR_BASE 0x2a0280000ULL
#define PMGR_SIZE 0x68000

static const struct s2r_subpage_range wdt[] = {
    {0x2a02d4000ULL, 0x4000}, {0x2a02c8258ULL, 4}, {0x2a02c0008ULL, 4},
    {0x2a02c000cULL, 4},      {0x2a02c0020ULL, 4},
};

#define WDT_COUNT (sizeof(wdt) / sizeof(wdt[0]))

/* Count the intersection with each disjoint half-open interval. In
 * particular, two adjacent watchdog words can own one unaligned access. */
static unsigned guard_bytes(u64 start, unsigned bytes)
{
    unsigned covered = 0;
    u64 end = start + bytes;

    for (size_t i = 0; i < WDT_COUNT; i++) {
        u64 lo = wdt[i].base, hi = lo + wdt[i].size;
        if (lo < start)
            lo = start;
        if (hi > end)
            hi = end;
        if (lo < hi)
            covered += hi - lo;
    }
    return covered;
}

static bool in_bank(u64 ipa, unsigned bytes)
{
    return ipa >= PMGR_BASE && ipa <= PMGR_BASE + PMGR_SIZE - bytes;
}

enum s2r_subpage_owner s2r_subpage_classify(const struct s2r_subpage_map *map,
                                            struct s2r_subpage_access access)
{
    if (!map || map->pmgr.base != PMGR_BASE || map->pmgr.size != PMGR_SIZE || !map->guards ||
        map->count != WDT_COUNT)
        return S2R_SUBPAGE_REFUSE;
    for (size_t i = 0; i < WDT_COUNT; i++)
        if (map->guards[i].base != wdt[i].base || map->guards[i].size != wdt[i].size)
            return S2R_SUBPAGE_REFUSE;

    unsigned bytes = access.bytes;
    if (!bytes || bytes > 64 || (bytes & (bytes - 1)))
        return S2R_SUBPAGE_REFUSE;

    unsigned first = SZ_4K - (access.ipa & (SZ_4K - 1));
    if (first > bytes)
        first = bytes;
    unsigned second = bytes - first;
    if (!in_bank(access.ipa, first) || (!second && access.next_page) ||
        (second && ((access.next_page & (SZ_4K - 1)) || !in_bank(access.next_page, second))))
        return S2R_SUBPAGE_REFUSE;

    unsigned guarded = guard_bytes(access.ipa, first);
    if (second)
        guarded += guard_bytes(access.next_page, second);
    if (guarded == bytes)
        return S2R_SUBPAGE_WDT;
    return guarded ? S2R_SUBPAGE_REFUSE : S2R_SUBPAGE_PMGR;
}

bool s2r_subpage_dispatch(const struct s2r_subpage_map *map, struct s2r_subpage_access access,
                          s2r_subpage_handler observe, void *ctx)
{
    /* No qualified watchdog emulation or write policy yet. Keep the guard
     * here so even an accepting observer cannot override a veto. */
    if (!observe || !ctx || access.write || access.bytes != sizeof(u32) || (access.ipa & 3))
        return false;
    if (s2r_subpage_classify(map, access) != S2R_SUBPAGE_PMGR)
        return false;
    return observe(ctx, &access);
}
