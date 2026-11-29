# nfcapd IPFIX template parser memory leak leads to remote memory exhaustion

## Summary

`nfcapd` allocates a `sequenceTable` for every IPFIX template record.  When a template
contains an element with the enterprise bit set and the template set ends before the
corresponding enterprise number, the parser returns without releasing that table.

A single unauthenticated 4120 byte UDP datagram therefore leaks 24 KiB of heap memory to
the collector.  Repeating it makes the resident memory of `nfcapd` grow linearly until the
process is killed by the OOM killer, which stops flow collection.

| Item | Value |
| --- | --- |
| Component | `nfcapd`, the flow collector of the nfdump project |
| Type | CWE-401 memory leak leading to CWE-400 remote resource exhaustion (DoS) |
| Location | `src/netflow/ipfix.c`, `Process_ipfix_template_add()` |
| Entry point | UDP collector port (9995 by default), no authentication |
| Trigger | one 4120 byte UDP datagram |
| Affected | nfdump 1.7.10-1 (Debian sid) and upstream master (`56103e7c`) |
| Impact | collector memory exhaustion, flow collection and statistics stop |

## Root cause

`Process_ipfix_template_add()` allocates the sequence table before it parses the field
descriptors.  The two length checks that run before the allocation return without leaking,
but the check inside the loop for enterprise elements returns with the table still
allocated:

```c
// src/netflow/ipfix.c (master)
sequence_t *sequenceTable = (sequence_t *)malloc((count + 4) * sizeof(sequence_t));
...
if (Enterprise) {
    size_required += 4;  // every enterprise element needs 4 more bytes
    if (size_left < size_required) {
        LogError(...);
        dbg_printf(...);
        return;                                     // <-- sequenceTable is leaked
    }
    ...
}
```

Normally the table is owned by the template and released with it.  This error path returns
before that hand over, so the memory is never reclaimed.

The leak is at `src/netflow/ipfix.c:909` in master (allocation at `:880`) and at
`src/netflow/ipfix.c:878` in v1.7.10 (allocation at `:848`); the code is identical in both
trees.

A second leak of the same kind exists in `Process_ipfix_option_templates()`
(master `src/netflow/ipfix.c:1115`, v1.7.10 `src/netflow/ipfix.c:1069`), where an
`optionTemplate_t` of 72 bytes (`sizeof(optionTemplate_t)`) is leaked on the enterprise element error path.

## Exploitation

The leaked size follows the field count of the template, which is limited by
`MAX_TEMPLATE_FIELDS` (1024):

```
(count + 4) * sizeof(sequence_t) = (1024 + 4) * 24 = 24672 bytes
```

The trigger is a single IPFIX message:

1. IPFIX message header (version 10, length, export time, sequence, observation domain).
2. Template Set (Set ID 2) with template ID 300 and a field count of 1024.
3. 1024 field specifiers; the last one carries the enterprise bit (`0x8000 | 8`) and the
   set ends right after its 4 byte type/length field, so the enterprise number is missing.

The message is 4120 bytes long.  `size_left` equals 4 x 1024, which passes the check that
runs before the allocation.  When the last field is parsed, `size_required` becomes 4100,
the parser returns early and the sequence table is leaked.  Every datagram leaks 24 KiB, a
6x amplification of the traffic.  The collector logs `Not enough data for template
elements! required: 4100, left: 4096` for every datagram but keeps running.

## Verification

Environment: Docker container running Debian sid with the official `nfdump` 1.7.10-1 package.

### 1. The collector is killed by the OOM killer

With a memory limit of 64 MB the collector is killed by the OOM killer while it processes
the leaking datagrams:

```
=== nfcapd IPFIX template parser memory leak (CWE-401) ===
collector RSS before: 2580 kB
datagrams sent: 20000
nfcapd killed, container exit code 137 (137 = SIGKILL from the OOM killer)
```

Reproduction: `sh poc/run.sh`.

### 2. Memory growth with the packaged collector

Without the memory limit the growth is linear and never plateaus:

```
nfcapd RSS before: 2512 kB
nfcapd RSS after  100000 datagrams: 349596 kB
nfcapd RSS after  200000 datagrams: 648092 kB
nfcapd RSS after  300000 datagrams: 948592 kB
nfcapd RSS after  400000 datagrams: 1248200 kB
nfcapd RSS after  500000 datagrams: 1502144 kB
```

500000 datagrams (about 2 GB of traffic) already push the collector to 1.5 GB of resident
memory; sending more exhausts it.

### 3. Confirmation of the leak location

Building upstream master with `-fsanitize=address` and sending five trigger datagrams gives
the exact leak location (this step only confirms the root cause, reproducing the issue does
not require rebuilding from source):

```
Direct leak of 123360 byte(s) in 5 object(s) allocated from:
    #0 malloc
    #1 Process_ipfix_template_add /src/src/netflow/ipfix.c:880
    #2 Process_ipfix_templates      /src/src/netflow/ipfix.c:800
    #3 Process_IPFIX                /src/src/netflow/ipfix.c:2178
    #4 run                         /src/src/nfcapd/nfcapd.c:458
```

123360 / 5 = 24672 bytes per datagram.

## Impact

- The collector runs out of memory and is killed, flow collection and statistics stop.
- Debian's `nfdump@.service` uses `Restart=no`, so the collector does not come back without
  manual intervention.
- The attack is cheap: one datagram triggers it, no authentication is required, the source
  address may be spoofed and the traffic amplification is 6x.

## Fix suggestion

Release the allocations on the error paths, in both places:

```c
// Process_ipfix_template_add()
if (size_left < size_required) {
    LogError(...);
    free(sequenceTable);
    return;
}

// Process_ipfix_option_templates()
if (size_left < 4) {
    LogError(...);
    free(optionTemplate);
    return;
}
```

A cleaner approach is to let the template parsers return an error code only and let the
caller release the temporary objects, so that future early returns cannot forget it again.

