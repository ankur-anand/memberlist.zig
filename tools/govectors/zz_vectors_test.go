// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

package memberlist

import (
	"bytes"
	"compress/lzw"
	"encoding/hex"
	"fmt"
	"net"
	"testing"
)

func hx(b []byte) string { return hex.EncodeToString(b) }

func TestZZDumpVectors(t *testing.T) {
	out := func(name string, typ messageType, v any) {
		buf, err := encode(typ, v, false)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("%s %s\n", name, hx(buf.Bytes()))
	}
	out("ping", pingMsg, &ping{SeqNo: 42, Node: "node-b", SourceAddr: net.ParseIP("10.0.0.1").To4(), SourcePort: 7946, SourceNode: "node-a"})
	out("ping_min", pingMsg, &ping{SeqNo: 1, Node: ""})
	out("indirect", indirectPingMsg, &indirectPingReq{SeqNo: 7, Target: net.ParseIP("10.0.0.2").To4(), Port: 7946, Node: "node-c", Nack: true, SourceAddr: net.ParseIP("10.0.0.1").To4(), SourcePort: 7946, SourceNode: "node-a"})
	out("ack", ackRespMsg, &ackResp{SeqNo: 42, Payload: nil})
	out("ack_payload", ackRespMsg, &ackResp{SeqNo: 300, Payload: []byte("hello")})
	out("nack", nackRespMsg, &nackResp{SeqNo: 70000})
	out("err", errMsg, &errResp{Error: "boom"})
	out("suspect", suspectMsg, &suspect{Incarnation: 5, Node: "node-b", From: "node-a"})
	out("alive", aliveMsg, &alive{Incarnation: 3, Node: "node-a", Addr: net.ParseIP("10.0.0.1").To4(), Port: 7946, Meta: []byte("meta"), Vsn: []uint8{1, 5, 2, 0, 0, 0}})
	out("alive_nilmeta", aliveMsg, &alive{Incarnation: 1, Node: "n", Addr: net.ParseIP("::1"), Port: 1, Meta: nil, Vsn: []uint8{1, 5, 2, 2, 5, 4}})
	out("dead", deadMsg, &dead{Incarnation: 9, Node: "node-b", From: "node-b"})
	out("pp_header", pushPullMsg, &pushPullHeader{Nodes: 2, UserStateLen: 300, Join: true})
	out("pp_header_big", pushPullMsg, &pushPullHeader{Nodes: 70000, UserStateLen: 0, Join: false})
	out("user_header", userMsg, &userMsgHeader{UserMsgLen: 5})
	out("push_node", pushPullMsg, &pushNodeState{Name: "node-a", Addr: net.ParseIP("10.0.0.1").To4(), Port: 7946, Meta: []byte("m"), Incarnation: 4, State: StateSuspect, Vsn: []uint8{1, 5, 2, 0, 0, 0}})
	long := make([]byte, 300)
	for i := range long {
		long[i] = byte(i)
	}
	out("alive_longmeta", aliveMsg, &alive{Incarnation: 0xFFFFFFFF, Node: string(bytes.Repeat([]byte("x"), 40)), Addr: net.ParseIP("10.0.0.1").To4(), Port: 65535, Meta: long, Vsn: []uint8{1, 5, 2, 0, 0, 0}})

	// compound
	a, _ := encode(pingMsg, &ping{SeqNo: 1, Node: "b"}, false)
	b, _ := encode(suspectMsg, &suspect{Incarnation: 1, Node: "b", From: "a"}, false)
	c := makeCompoundMessage([][]byte{a.Bytes(), b.Bytes()})
	fmt.Printf("compound %s\n", hx(c.Bytes()))

	// lzw raw vectors
	for i, in := range [][]byte{[]byte(""), []byte("a"), []byte("TOBEORNOTTOBEORTOBEORNOT"), bytes.Repeat([]byte("abcabcabd"), 600), long} {
		var w bytes.Buffer
		lw := lzw.NewWriter(&w, lzw.LSB, 8)
		lw.Write(in)
		lw.Close()
		fmt.Printf("lzw%d %s %s\n", i, hx(in), hx(w.Bytes()))
	}
	// compressed message
	cp, _ := compressPayload(c.Bytes(), false)
	fmt.Printf("compress %s %s\n", hx(c.Bytes()), hx(cp.Bytes()))

	// encryption: decrypt-only vectors (nonce random) key 16 and 32, vsn 0 and 1, with label
	key16 := []byte("0123456789abcdef")
	key32 := []byte("0123456789abcdef0123456789abcdef")
	for _, k := range [][]byte{key16, key32} {
		for _, vsn := range []encryptionVersion{0, 1} {
			var dst bytes.Buffer
			encryptPayload(vsn, k, []byte("secret message"), []byte("lbl"), &dst)
			fmt.Printf("enc %s %d %s %s %s\n", hx(k), vsn, hx([]byte("secret message")), hx([]byte("lbl")), hx(dst.Bytes()))
		}
	}
	// label
	lb, _ := AddLabelHeaderToPacket([]byte{1, 2, 3}, "prod")
	fmt.Printf("label %s\n", hx(lb))
}
