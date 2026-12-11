################################################################################
# Copyright (C) 2026 the Eclipse BaSyx Authors and Fraunhofer IESE
#
# Permission is hereby granted, free of charge, to any person obtaining
# a copy of this software and associated documentation files (the
# "Software"), to deal in the Software without restriction, including
# without limitation the rights to use, copy, modify, merge, publish,
# distribute, sublicense, and/or sell copies of the Software, and to
# permit persons to whom the Software is furnished to do so, subject to
# the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
# LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
# OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
# WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
#
# SPDX-License-Identifier: MIT
################################################################################

import subprocess
import time
from concurrent.futures import ThreadPoolExecutor


def cpu_seconds(value):
    day, separator, clock = value.partition("-")
    seconds = int(day) * 86400 if separator else 0
    for position, component in enumerate(
        reversed((clock if separator else day).split(":"))
    ):
        seconds += float(component) * (60**position)
    return seconds


def process_sample(pids):
    command = [
        "ps",
        "-o",
        "pid=,rss=,time=",
        "-p",
        ",".join(str(pid) for pid in pids.values()),
    ]
    output = subprocess.check_output(command, text=True)
    processes = {}
    for line in output.splitlines():
        raw_pid, rss, cpu = line.split()
        processes[int(raw_pid)] = {"rss_kib": int(rss), "cpu_seconds": cpu_seconds(cpu)}
    if processes.keys() != set(pids.values()):
        raise RuntimeError("BENCH-RESOURCE-PROCESS missing running service")
    return {role: processes[pid] for role, pid in pids.items()}


def observe_processes(pids, requests, verify):
    before = process_sample(pids)
    samples = [before]

    def run_requests():
        for _ in range(requests):
            verify()

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=1) as executor:
        run = executor.submit(run_requests)
        while not run.done():
            samples.append(process_sample(pids))
            time.sleep(0.01)
        run.result()
    observations_seconds = time.monotonic() - start
    after = process_sample(pids)
    samples.append(after)
    roles = {}
    for role in pids:
        peak = max(sample[role]["rss_kib"] for sample in samples)
        roles[role] = {
            "initial_rss_kib": before[role]["rss_kib"],
            "peak_sampled_rss_kib": peak,
            "growth_kib": peak - before[role]["rss_kib"],
            "final_rss_kib": after[role]["rss_kib"],
            "cpu_seconds": after[role]["cpu_seconds"] - before[role]["cpu_seconds"],
        }
    return {
        "verified_requests": requests,
        "samples": len(samples),
        "elapsed_seconds": observations_seconds,
        "minimum_interval_seconds": 0.01,
        "processes": roles,
    }
