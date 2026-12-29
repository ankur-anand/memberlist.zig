# memberlist.zig

A Zig 0.16 port of [HashiCorp memberlist](https://github.com/hashicorp/memberlist): SWIM gossip
membership with Lifeguard. It is wire-compatible with the Go library and has no dependencies.

## Design

- **Sans-I/O core** (`src/core.zig`). The core is a single-owner state machine. You feed it
  packets, stream bytes and ticks, each with `now`, and drain packets, stream commands and
  events from it. It never touches sockets, clocks or threads, so runs are deterministic.
- **Bounded memory.** `Memberlist.init` allocates everything up front, sized by `Options`
  (members, broadcasts, streams, queues). When a limit is reached the work is refused and
  counted in `counters`; the core never allocates later.
- **TigerStyle:**
  - assertions and comptime checks on how limits relate to each other;
  - explicitly sized integers;
  - no recursion: packet layers decode in a fixed order, and msgpack skipping is iterative.
- **`std.Io` driver** (`src/driver.zig`). One task owns the core. Background tasks only move
  bytes (UDP receive, TCP accept, per-connection reader and writer, ticker) through one bounded
  queue.

## Wire compatibility

Checked byte for byte against vectors generated from Go:

- msgpack encoding as go-msgpack does it;
- message framing, compound packets and CRC;
- LZW compression;
- AES-GCM (versions 0 and 1) and labels.

The vector generator is in `tools/govectors`. The test suite includes interop runs against real
Go nodes: join both ways, gossip, probes, encryption with a label, leave, and crash detection
both ways.

## Differences from Go

- **24-byte (AES-192) keys are rejected**, because Zig std has no AES-192-GCM.
- **Messages in a packet are handled in order, inline.** Go hands some of them to another
  goroutine.
- **Inbound streams beyond `streams_max` are refused**, so join bursts must be retried. The
  join reports `join_completed{contacted = 0}`.
- **Not yet implemented:**
  - CIDR allow-lists;
  - the merge delegate (use `alive_filter` for admission);
  - the conflict delegate (you get a `member_conflict` event instead);
  - a dedicated key-rotation API (rotation works today through the `keyring` field: `add`,
    `use`, `remove`; see the rolling rotation test).
- **No automatic healing after long partitions.** As in Go, dead members are never probed, so
  the halves stay apart until the application rejoins them, the way Serf's reconnector does.

## Usage

```sh
zig build test               # unit, golden-vector, fuzz, simulation and loopback tests
zig build test -Doptimize=ReleaseSafe -Dfuzz-iterations=200000 -Dfuzz-seed=7   # fuzz soak
zig build test -Doptimize=ReleaseSafe -Dchaos-seeds=200                         # chaos soak
zig build                    # zig-out/bin/memberlist-node
zig-out/bin/memberlist-node --name a --bind 127.0.0.1:7946
zig-out/bin/memberlist-node --name b --bind 127.0.0.1:7947 --join 127.0.0.1:7946
```

To check interop, start a Go node from `tools/interop` (`go run . -name go-a -bind
127.0.0.1:7001`) and join it with `memberlist-node`.

## Layout

| File | Purpose |
| --- | --- |
| `core.zig` | Membership state machine: probe, suspicion, gossip, push/pull |
| `driver.zig` | `std.Io` UDP/TCP driver |
| `members.zig` | Member table, suspicion timers, random sampling |
| `broadcast_queue.zig` | Transmit-limited broadcast queue |
| `packet.zig`, `stream.zig` | Packet and stream framing (label, encryption, CRC, compression) |
| `messages.zig`, `msgpack.zig` | Wire messages |
| `lzw.zig`, `security.zig` | Compression, AES-GCM and the keyring |
| `testing/simulator.zig` | Deterministic cluster simulator |
| `simulation_test.zig` | Scenario tests, including chaos with crashes, restarts, partitions and loss; invariants checked after every step |
| `fuzz_test.zig` | Mutation fuzzing of every network decoder and of the core end to end |

## License

This project is licensed under the [Mozilla Public License 2.0](LICENSE). It is a port of
[hashicorp/memberlist](https://github.com/hashicorp/memberlist) (MPL-2.0, Copyright IBM Corp.
2013, 2026), and files containing ported code carry that notice in their headers.

`src/lzw.zig` is a port of Go's `compress/lzw` and stays under the BSD-3-Clause license, with the
Go Authors' copyright notice retained ([LICENSES/BSD-3-Clause-Go.txt](LICENSES/BSD-3-Clause-Go.txt)).

See [NOTICE](NOTICE) for the full attribution.
