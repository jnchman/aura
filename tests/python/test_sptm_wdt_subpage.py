# SPDX-License-Identifier: MIT
"""Exercise the standalone J516C classifier and offline guard with a byte oracle and no hardware."""

from pathlib import Path
import subprocess

import pytest


SRC = Path(__file__).resolve().parents[2] / "src"

HARNESS = r"""
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "sptm_virt_s2r_subpage.h"

#define BANK 0x2a0280000ULL
#define SIZE 0x68000
#define PAGE 4096

static struct s2r_subpage_range guards[] = {
    {BANK + 0x54000, 16384},
    {BANK + 0x48258, 4},
    {BANK + 0x40008, 4},
    {BANK + 0x4000c, 4},
    {BANK + 0x40020, 4},
    {BANK + 0x10000, 16384}, /* synthetic extra owner */
};
static const struct s2r_subpage_map map = {{BANK, SIZE}, guards, 5};

struct probe {
    struct s2r_subpage_access expected;
    unsigned observed;
    bool succeed;
};

static bool observe(void *ctx, const struct s2r_subpage_access *a)
{
    struct probe *p = ctx;
    assert(p);
    p->observed++;
    assert(a->ipa == p->expected.ipa && a->next_page == p->expected.next_page);
    assert(a->bytes == p->expected.bytes && a->write == p->expected.write);
    return p->succeed;
}

static void check(const struct s2r_subpage_map *m, struct s2r_subpage_access a,
                  enum s2r_subpage_owner want)
{
    struct probe p = {.expected = a, .succeed = true};
    assert(s2r_subpage_classify(m, a) == want);
    bool allowed = want == S2R_SUBPAGE_PMGR && !a.write && a.bytes == 4 && a.ipa % 4 == 0;
    assert(s2r_subpage_dispatch(m, a, observe, &p) == allowed);
    assert(p.observed == allowed);
}

/* Independent byte oracle for well-formed operations, including noncontiguous
 * translations. Merge adjacent words, and use offsets within the 4K pages. */
static enum s2r_subpage_owner oracle(struct s2r_subpage_access a)
{
    bool wdt = false, pmgr = false;
    for (unsigned i = 0; i < a.bytes; i++) {
        unsigned offset = a.ipa % PAGE + i;
        u64 addr = offset < PAGE ? a.ipa + i : a.next_page + offset - PAGE;
        if (addr < BANK || addr >= BANK + SIZE)
            return S2R_SUBPAGE_REFUSE;
        unsigned page = (addr - BANK) / PAGE, pos = addr % PAGE;
        if ((page >= 84 && page <= 87) ||
            (page == 72 && pos >= 0x258 && pos <= 0x25b) ||
            (page == 64 && ((pos >= 8 && pos <= 15) || (pos >= 32 && pos <= 35))))
            wdt = true;
        else
            pmgr = true;
    }
    if (wdt && pmgr)
        return S2R_SUBPAGE_REFUSE;
    return wdt ? S2R_SUBPAGE_WDT : S2R_SUBPAGE_PMGR;
}

static void sweep(unsigned bytes, bool write)
{
    for (u64 ipa = BANK; ipa < BANK + SIZE; ipa++) {
        struct s2r_subpage_access a = {.ipa = ipa, .bytes = bytes, .write = write};
        if (ipa % PAGE + bytes > PAGE)
            a.next_page = ipa - ipa % PAGE + PAGE;
        check(&map, a, oracle(a));
    }
}

static void split(bool write)
{
    /* Every possible split point, both first-page owners and every possible
     * target page (including aliases and the first outside page). */
    for (unsigned bytes = 2; bytes <= 64; bytes *= 2)
        for (unsigned tail = 1; tail < bytes; tail++)
            for (unsigned page = 0; page <= SIZE / PAGE; page++)
                for (unsigned first = 83; first <= 84; first++) {
                    struct s2r_subpage_access a = {
                        BANK + (first + 1) * PAGE - tail, BANK + page * PAGE, bytes, write
                    };
                    check(&map, a, oracle(a));
                }
}

static void inventory(struct s2r_subpage_access a)
{
    check(NULL, a, S2R_SUBPAGE_REFUSE);
    struct s2r_subpage_map m = map;
    m.guards = NULL;
    check(&m, a, S2R_SUBPAGE_REFUSE);
    m = map;
    m.pmgr.base++;
    check(&m, a, S2R_SUBPAGE_REFUSE);
    m = map;
    m.pmgr.size--;
    check(&m, a, S2R_SUBPAGE_REFUSE);
    m = map;
    for (m.count = 0; m.count <= 6; m.count++)
        if (m.count != 5)
            check(&m, a, S2R_SUBPAGE_REFUSE);
    m.count = SIZE_MAX;
    check(&m, a, S2R_SUBPAGE_REFUSE);
    for (unsigned i = 0; i < map.count; i++) {
        struct s2r_subpage_range saved = guards[i];
        guards[i].base++;
        check(&map, a, S2R_SUBPAGE_REFUSE);
        guards[i] = saved;
        guards[i].size--;
        check(&map, a, S2R_SUBPAGE_REFUSE);
        guards[i] = guards[(i + 1) % map.count];
        check(&map, a, S2R_SUBPAGE_REFUSE);
        guards[i] = saved;
    }
}

static void invalid(bool write)
{
    const struct s2r_subpage_access cases[] = {
        {0, 0, 4, write}, {BANK - 1, BANK, 2, write}, {BANK + SIZE, 0, 1, write},
        {0x2a05c4000ULL, 0, 4, write}, /* timer */
        {UINT64_MAX - 1, BANK, 4, write}, {BANK, 0, 0, write},
        {BANK, 0, 3, write}, {BANK, 0, 128, write}, {BANK, 0, UINT_MAX, write},
        {BANK, BANK, 1, write}, {BANK, BANK, 4, write}, {BANK + 4095, 0, 2, write},
        {BANK + 4095, BANK + 1, 2, write}, {BANK + 4095, BANK - PAGE, 2, write},
        {BANK + 4095, UINT64_MAX - 4095, 64, write},
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        check(&map, cases[i], S2R_SUBPAGE_REFUSE);
}

static void failure(bool write)
{
    struct s2r_subpage_access w = {BANK + 0x5401c, 0, 4, write};
    struct s2r_subpage_access p = {BANK + 0x40010, 0, 4, write};
    struct probe probe = {.expected = p};
    assert(!s2r_subpage_dispatch(&map, w, NULL, &probe));
    assert(!s2r_subpage_dispatch(&map, p, NULL, &probe));
    assert(!s2r_subpage_dispatch(&map, w, observe, NULL));
    assert(!s2r_subpage_dispatch(&map, p, observe, NULL));
    assert(!s2r_subpage_dispatch(&map, w, observe, &probe));
    assert(!probe.observed);
    assert(!s2r_subpage_dispatch(&map, p, observe, &probe));
    assert(probe.observed == !write); /* A refusing observer gets no retry. */
}

/* A deliberately permissive mock bus. Model the targeted word and the
 * pending data in the context. The guard must never need either value. */
struct bus {
    u32 word, data;
    unsigned reads, writes;
};

static bool transfer(void *ctx, const struct s2r_subpage_access *a)
{
    struct bus *b = ctx;
    if (a->write) {
        b->writes++;
        b->word = b->data;
    } else {
        b->reads++;
        b->data = b->word;
    }
    return true;
}

static void watchdog(void)
{
    /* Include primary count/alarm/control, WD2 count/bite/bark/control,
     * unknown words and all four standalone registers (including reconfig). */
    const u32 patterns[] = {0, 1, 2, 4, 0x10, 0x30, UINT32_MAX, 0xaaaaaaaa, 0x55555555};
    for (size_t i = 0; i < map.count; i++)
        for (u64 off = 0; off < guards[i].size; off += 4)
            for (size_t j = 0; j < sizeof(patterns) / sizeof(patterns[0]); j++) {
                struct s2r_subpage_access a = {guards[i].base + off, 0, 4, true};
                struct bus b = {.word = ~patterns[j], .data = patterns[j]};
                assert(!s2r_subpage_dispatch(&map, a, transfer, &b));
                a.write = false;
                assert(!s2r_subpage_dispatch(&map, a, transfer, &b));
                assert(!b.reads && !b.writes);
                assert(b.word == ~patterns[j] && b.data == patterns[j]);
            }

    /* Positive controls. The mock can change state, and a PMGR read next
     * to two adjacent watchdog words reaches that same mock exactly once. */
    struct bus b = {.word = 4};
    struct s2r_subpage_access a = {BANK + 0x5401c, 0, 4, true};
    assert(transfer(&b, &a) && b.writes == 1 && b.word == 0);
    b.word = 123;
    a = (struct s2r_subpage_access){BANK + 0x40010, 0, 4, false};
    assert(s2r_subpage_dispatch(&map, a, transfer, &b));
    assert(b.reads == 1 && b.writes == 1 && b.data == 123);
}

int main(int argc, char **argv)
{
    assert(argc == 3);
    bool write = !strcmp(argv[2], "write");
    if (!strcmp(argv[1], "inventory")) {
        inventory((struct s2r_subpage_access){BANK + 0x40008, 0, 4, true});
        /* Prove bad inventory also blocks an otherwise permitted PMGR read. */
        inventory((struct s2r_subpage_access){BANK + 0x40010, 0, 4, false});
    } else if (!strcmp(argv[1], "watchdog"))
        watchdog();
    else if (!strcmp(argv[1], "split"))
        split(write);
    else if (!strcmp(argv[1], "invalid"))
        invalid(write);
    else if (!strcmp(argv[1], "failure"))
        failure(write);
    else
        sweep(atoi(argv[1]), write);
}
"""


@pytest.fixture(scope="module")
def router(tmp_path_factory):
    build = tmp_path_factory.mktemp("wdt-subpage")
    source = build / "test.c"
    source.write_text(HARNESS)
    exe = build / "test"
    subprocess.run([
        "clang", "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
        "-iquote", str(SRC), str(source), str(SRC / "sptm_virt_s2r_subpage.c"), "-o", str(exe),
    ], check=True)
    return exe


@pytest.mark.parametrize("direction", ["read", "write"])
@pytest.mark.parametrize("case", [1, 2, 4, 8, 16, 32, 64, "split", "invalid", "failure"])
def test_routing(router, direction, case):
    subprocess.run([router, str(case), direction], check=True, timeout=30)


def test_guard_inventory(router):
    subprocess.run([router, "inventory", "write"], check=True, timeout=30)


def test_watchdog_has_no_bus_effects(router):
    subprocess.run([router, "watchdog", "write"], check=True, timeout=30)
