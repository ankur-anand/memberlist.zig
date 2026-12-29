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
- **Threaded runtime** (`src/node.zig`). `Node` runs the core on real sockets through
  `std.Io`:
  - one core task owns the core, and sleeps until an input arrives or its next timer is due;
  - other tasks only move bytes: a UDP receiver, a TCP acceptor, and a reader and writer per
    open stream;
  - every `Node` method is safe to call from any thread, and calls that wait on the protocol
    (`join`, `leave`, `ping`) are bounded by timeouts;
  - the core task never waits on another task, so the runtime cannot deadlock.
- **No lost membership events.** Membership events are derived from what the application was
  last told about each member, not queued one by one. Several changes to one member arrive
  as the fewest events that bring the application up to date, and a slow consumer delays
  only its own events, never the protocol.

## Wire compatibility

Checked byte for byte against vectors generated from Go:

- msgpack encoding as go-msgpack does it;
- message framing, compound packets and CRC;
- LZW compression;
- AES-GCM (versions 0 and 1) and labels.

The vector generator is in `tools/govectors`. Live interop with real Go nodes, run by hand with
`tools/interop` and not yet part of `zig build test`, covers joins both ways, gossip, probes,
encryption with a label, leave, and crash detection both ways.

## Differences from Go

- **24-byte (AES-192) keys are rejected**, because Zig std has no AES-192-GCM.
- **Messages in a packet are handled in order, inline.** Go hands some of them to another
  goroutine.
- **Stream slots are split into inbound and outbound** (`streams_inbound_max`, half by
  default). The runtime accepts only while an inbound slot is free, so a burst of joins waits
  in the kernel's listen backlog instead of failing, and can't take the slots this node needs
  for its own probes and push/pulls.
- **Events are pulled, not delivered by callback.** Go calls its delegates on its own
  goroutines, and a slow delegate slows memberlist. Here the application reads `next_event()`
  on its own thread. When it falls behind, user messages are dropped and counted
  (`Stats.events_dropped`); membership changes are never dropped.
- **A dead member stays in the table until the application has been told it left.** Go
  forgets members on a timer whether or not anyone was notified.
- **Not yet implemented:**
  - CIDR allow-lists;
  - the merge delegate (use `alive_filter` for admission);
  - the conflict delegate (you get a `member_conflict` event instead);
  - a dedicated key-rotation API (rotation works today through the `keyring` field: `add`,
    `use`, `remove`; see the rolling rotation test).
- **No automatic healing after long partitions.** As in Go, dead members are never probed, so
  the halves stay apart until the application rejoins them, the way Serf's reconnector does.

## Usage

```zig
const memberlist = @import("memberlist");

var node: memberlist.Node = undefined;
try node.init(io, gpa, .{
    .bind = try .parse("10.0.0.5:7946"),
    .memberlist = .{ .name = "cache-1", .advertise = .{}, .seed = seed, .meta = "zone=a" },
});
defer node.deinit();
try node.start();                           // returns at once
_ = try node.join(&.{try .parse("10.0.0.4:7946")});

// From any thread:
try node.update_meta("zone=a,load=0.7");
try node.broadcast("invalidate:user:42");
var buffer: [256]memberlist.Member = undefined;
const members = try node.members(&buffer);

// On the application's own thread, until the node stops:
while (try node.next_event()) |event| switch (event) {
    .member_joined => |member| ring.put(member.name(), member.address),
    .member_left => |member| ring.remove(member.name()),
    else => {},
};

try node.leave(5_000);                      // waits until the leave has been gossiped
node.stop();                                // next_event returns null; then deinit
```

`seed` must come from a secure source (`io.randomSecure`). To embed the protocol in your own
event loop instead, use `memberlist.core.Memberlist` directly.

```sh
zig build test               # unit, golden-vector, fuzz, simulation and runtime tests
zig build test -Dtest-filter=lifeguard                                          # matching tests only
zig build test -Dtsan        # ThreadSanitizer (Linux; it crashes on macOS with Zig 0.16)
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
| `node.zig` | Threaded runtime: `Node`, on `std.Io` UDP and TCP |
| `node_test.zig` | Runtime tests over loopback: many callers, slow consumer, shutdown, join burst |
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
