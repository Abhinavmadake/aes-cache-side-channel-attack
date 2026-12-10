# Copyright (c) 2015 Jason Power
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are
# met: redistributions of source code must retain the above copyright
# notice, this list of conditions and the following disclaimer;
# redistributions in binary form must reproduce the above copyright
# notice, this list of conditions and the following disclaimer in the
# documentation and/or other materials provided with the distribution;
# neither the name of the copyright holders nor the names of its
# contributors may be used to endorse or promote products derived from
# this software without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
# LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
# A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
# OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
# LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
# DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
# THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

# Self-contained gem5 SE config for the AES cache-attack experiments.
# Unlike the learning-gem5 configs it does NOT import `common`, so it runs
# straight from this repo. Select CPU model and prefetcher on the command line:
#
#   gem5.opt configs/o3_cache.py <binary> [cpu=o3|timing] [pf=none|stride|tagged] [pfl2=0|1]
#
# Two-level classic cache hierarchy, 1 GHz, 512 MiB DDR3, matching the sizes
# used for the TimingSimpleCPU runs. Based on the learning_gem5 Part 1
# two_level.py and caches.py.

import sys
import m5
from m5.objects import *

binary = None
cpu_type = "o3"
pf = "none"
pfl2 = False
for a in sys.argv[1:]:
    if a.startswith("cpu="):
        cpu_type = a.split("=", 1)[1]
    elif a.startswith("pf="):
        pf = a.split("=", 1)[1]
    elif a.startswith("pfl2="):
        pfl2 = a.split("=", 1)[1] not in ("0", "false", "no")
    elif not a.startswith("-"):
        binary = a
assert binary, "usage: o3_cache.py <binary> [cpu=o3|timing] [pf=none|stride|tagged] [pfl2=0|1]"


class L1Cache(Cache):
    assoc = 2
    tag_latency = 2
    data_latency = 2
    response_latency = 2
    mshrs = 4
    tgts_per_mshr = 20


class L1ICache(L1Cache):
    size = "16KiB"


class L1DCache(L1Cache):
    size = "64KiB"


class L2Cache(Cache):
    size = "256KiB"
    assoc = 8
    tag_latency = 20
    data_latency = 20
    response_latency = 20
    mshrs = 20
    tgts_per_mshr = 12


def make_prefetcher(kind):
    if kind == "stride":
        return StridePrefetcher()
    if kind == "tagged":
        return TaggedPrefetcher()
    return None


system = System()
system.clk_domain = SrcClockDomain()
system.clk_domain.clock = "1GHz"
system.clk_domain.voltage_domain = VoltageDomain()
system.mem_mode = "timing"
system.mem_ranges = [AddrRange("512MiB")]

system.cpu = X86O3CPU() if cpu_type == "o3" else X86TimingSimpleCPU()

system.cpu.icache = L1ICache()
system.cpu.dcache = L1DCache()
_p = make_prefetcher(pf)
if _p is not None:
    system.cpu.dcache.prefetcher = _p

system.cpu.icache.cpu_side = system.cpu.icache_port
system.cpu.dcache.cpu_side = system.cpu.dcache_port

system.l2bus = L2XBar()
system.cpu.icache.mem_side = system.l2bus.cpu_side_ports
system.cpu.dcache.mem_side = system.l2bus.cpu_side_ports

system.l2cache = L2Cache()
if pfl2:
    system.l2cache.prefetcher = StridePrefetcher()
system.l2cache.cpu_side = system.l2bus.mem_side_ports

system.membus = SystemXBar()
system.l2cache.mem_side = system.membus.cpu_side_ports

system.cpu.createInterruptController()
system.cpu.interrupts[0].pio = system.membus.mem_side_ports
system.cpu.interrupts[0].int_requestor = system.membus.cpu_side_ports
system.cpu.interrupts[0].int_responder = system.membus.mem_side_ports
system.system_port = system.membus.cpu_side_ports

system.mem_ctrl = MemCtrl()
system.mem_ctrl.dram = DDR3_1600_8x8()
system.mem_ctrl.dram.range = system.mem_ranges[0]
system.mem_ctrl.port = system.membus.mem_side_ports

system.workload = SEWorkload.init_compatible(binary)
process = Process()
process.cmd = [binary]
system.cpu.workload = process
system.cpu.createThreads()

root = Root(full_system=False, system=system)
m5.instantiate()
print("Running: cpu=%s pf=%s pfl2=%s binary=%s" % (cpu_type, pf, pfl2, binary))
exit_event = m5.simulate()
print("Exiting @ tick %d because %s" % (m5.curTick(), exit_event.getCause()))
