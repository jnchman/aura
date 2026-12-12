# SPDX-License-Identifier: MIT
"""smp.c's cpu_start_bit(), built for the host: each core's bit in the PMGR's start and stop words.

T6031 (J516C, 27.2 ADT) packs its clusters from bits {0, 4, 10}: its pmgr "clusters" property is
<4 0x40006 0xa0006> (first bit << 16 | cores), and /cpus gives cpu0..15 as E 0x0..0x3,
P 0x100..0x105 and P 0x200..0x205. Every other chip keeps the bit it had.
"""
from pathlib import Path
import os
import re
import shutil
import subprocess

import pytest

from adt_host import adt_blob, adt_library, strs, u32
from host_compiler import host_cc

REPO = Path(__file__).resolve().parents[2]

# (die, cluster, core) for cpu-id 0..15, from the J516C 27.2 ADT's /cpus reg values.
T6031_CPUS = [(0, 0, c) for c in range(4)] + [(0, 1, c) for c in range(6)] + \
             [(0, 2, c) for c in range(6)]


@pytest.fixture(scope="module")
def start_bit(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("smp_start_bit")
    src = (REPO / "src/smp.c").read_text()
    info = re.search(r"struct cpu_info \{.*?\n\};\n", src, re.S)[0]
    funcs = src[src.index("static bool smp_init_cpu_start_bits("):
                src.index("static bool t8142_prepare_reset_vector(")]
    chips = "".join(re.findall(r"#define T\w+ 0x[0-9a-fA-F]+\n", (REPO / "src/soc.h").read_text()))
    for name in ("adt.h", "types.h", "smp_asm.h"):
        shutil.copy(REPO / "src" / name, tmp)
    code = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "adt.h"
#include "smp_asm.h"
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
void *adt;
static u32 size;
u32 adt_get_size(void) { return size; }
static u32 chip_id;
''' + chips + info + "static struct cpu_info cpu_info[MAX_CPUS];\n" + funcs + r'''
int main(int argc, char **argv)
{
    assert(argc == 3);
    chip_id = strtoul(argv[1], NULL, 0);
    FILE *f = fopen(argv[2], "rb");
    assert(f && !fseek(f, 0, SEEK_END));
    size = ftell(f);
    adt = malloc(size);
    assert(adt && !fseek(f, 0, SEEK_SET) && fread(adt, 1, size, f) == size);
    fclose(f);
    int node = adt_path_offset(adt, "/cpus");
    ADT_FOREACH_CHILD(adt, node)
    {
        u32 id, reg, die = 0;
        assert(ADT_GETPROP(adt, node, "cpu-id", &id) == 4 && id < MAX_CPUS);
        assert(ADT_GETPROP(adt, node, "reg", &reg) == 4);
        ADT_GETPROP(adt, node, "die-id", &die);
        cpu_info[id] = (struct cpu_info){.valid = true, .die = die, .cluster = (reg >> 8) & 7,
                                        .core = reg & 0xff};
    }
    if (smp_init_cpu_start_bits(adt_path_offset(adt, "/arm-io/pmgr")))
        for (int i = 0; i < MAX_CPUS; i++)
            if (cpu_info[i].valid)
                printf("%x\n", cpu_start_bit(i, &cpu_info[i]));
    return 0;
}
'''
    exe = tmp / "start_bit"
    source = tmp / "start_bit.c"
    source.write_text(code)
    subprocess.run([*host_cc(), "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    str(source), str(adt_library(tmp)), "-o", str(exe)], check=True)

    def run(chip, cpus, clusters=u32(4, 0x40006, 0xa0006), compat=None, live=None):
        tree = tmp / "synthetic.adt"
        if not live:
            props = {"compatible": strs(*(compat or [f"pmgr1,t{chip:x}"]))}
            if clusters is not None:
                props["clusters"] = clusters
            nodes = [{"name": f"cpu{i}", "props": {"reg": u32(cl << 8 | core),
                      "cpu-id": u32(i), "die-id": u32(die)}}
                     for i, (die, cl, core) in enumerate(cpus)]
            tree.write_bytes(adt_blob({"name": "device-tree", "children": [
                {"name": "arm-io", "children": [{"name": "pmgr", "props": props}]},
                {"name": "cpus", "children": nodes}]}))
        out = subprocess.run([str(exe), hex(chip), live or str(tree)], check=True,
                             capture_output=True, text=True).stdout
        return [int(v, 16) for v in out.split()]
    return run


@pytest.mark.skipif(not os.environ.get("T6031_ADT"), reason="need T6031_ADT")
def test_t6031_adt(start_bit):
    assert start_bit(0x6031, [], live=os.environ["T6031_ADT"]) == [1 << i for i in range(16)]


@pytest.mark.parametrize("clusters", [
    None, b"", u32(4, 0x40006), u32(4, 0x40006, 0xa0006, 0x100001),
    u32(4, 0x40006, 0x80006), u32(4, 0x40006, 0xb0006), u32(4, 0x40006, 0xa0000),
    u32(4, 0x40006, 0xa0017), u32(4, 0x40006, 0xffff0006),
])
def test_invalid_banks_refuse_all(start_bit, clusters):
    assert start_bit(0x6031, T6031_CPUS, clusters) == []


def test_t6031_wrong_pmgr_or_duplicate_cpu(start_bit):
    assert start_bit(0x6031, T6031_CPUS, compat=["pmgr1,t6030"]) == []
    assert start_bit(0x6031, T6031_CPUS + [(0, 1, 5)]) == []
    assert start_bit(0x6031, [(1, 1, 5)]) == []


def test_adt_supplies_the_bank_start(start_bit):
    assert start_bit(0x6031, [(0, 2, 0)], u32(4, 0x40005, 0x90006)) == [1 << 9]


def test_t6031_all_sixteen_cores(start_bit):
    bits = start_bit(0x6031, T6031_CPUS)
    # cpu-id n gets bit n: P0 keeps bits 4..9, P1 takes 10..15.
    assert bits == [1 << n for n in range(16)]
    assert sum(bits) == 0xFFFF


def test_t6031_no_p1_alias(start_bit):
    # 4 * cluster + core put P1 core 0..1 on P0 core 4..5's bits 8..9 and never reached 14..15.
    p0c4, p0c5, p1c0, p1c1 = start_bit(0x6031, [(0, 1, 4), (0, 1, 5), (0, 2, 0), (0, 2, 1)])
    assert (p0c4, p0c5, p1c0, p1c1) == (1 << 8, 1 << 9, 1 << 10, 1 << 11)


def test_t6031_cluster_out_of_range(start_bit):
    assert start_bit(0x6031, [(0, 3, 0)]) == []


def test_t6031_core_out_of_range(start_bit):
    for cpu in [(0, 0, 4), (0, 1, 6), (0, 2, 6), (0, 2, 31), (0, 2, 255)]:
        assert start_bit(0x6031, [(0, 0, 0), cpu]) == []


def test_t6031_binned_sku(start_bit):
    # 14-core binned T6031 (4E + 5P0 + 5P1): P0 having 5 cores leaves P1 core 0 at BIT(10)
    # (logical cpu-id 9), and a fused hole does not shift physical bits.
    binned = [(0, 0, c) for c in range(4)] + [(0, 1, c) for c in range(5)] + \
             [(0, 2, c) for c in range(5)]
    bits = start_bit(0x6031, binned)
    assert bits[9] == 1 << 10
    assert bits == [1 << c for c in range(4)] + [1 << (4 + c) for c in range(5)] + \
                   [1 << (10 + c) for c in range(5)]
    # Non-contiguous fused core in P0 (core 5 at logical index 7) still maps to BIT(9).
    fused = [(0, 0, c) for c in range(4)] + [(0, 1, 0), (0, 1, 1), (0, 1, 2), (0, 1, 5), (0, 2, 5)]
    fused_bits = start_bit(0x6031, fused)
    assert fused_bits[7] == 1 << 9
    assert fused_bits[8] == 1 << 15


@pytest.mark.parametrize("chip", [0x6030, 0x6034, 0x6040, 0x6041, 0x8112, 0x6020, 0x8103])
def test_four_core_banks_unchanged(start_bit, chip):
    cpus = [(0, cl, c) for cl in range(3) for c in range(6)]
    assert start_bit(chip, cpus) == [1 << (4 * cl + c) for _d, cl, c in cpus]


@pytest.mark.parametrize("chip", [0x6032, 0x6034])
def test_t6031_fallback_preserves_sibling_banks(start_bit, chip):
    cpus = [(0, 0, 0), (0, 1, 4), (0, 2, 0)]
    if chip == 0x6032:
        cpus.append((1, 0, 0))
    compat = [f"pmgr1,t{chip:x}", "pmgr1,t6031"]
    expected = [1 << (4 * cl + core) for _, cl, core in cpus]
    assert start_bit(chip, cpus, compat=compat) == expected


def test_t6050_six_core_banks_unchanged(start_bit):
    cpus = [(d, cl, c) for d in range(2) for cl in range(3) for c in range(6)]
    assert start_bit(0x6050, cpus) == [1 << (6 * cl + c) for _d, cl, c in cpus]


def test_t8142_by_index_unchanged(start_bit):
    cpus = [(0, 0, c) for c in range(6)] + [(0, 1, c) for c in range(4)]
    assert start_bit(0x8142, cpus) == [1 << i for i in range(10)]
