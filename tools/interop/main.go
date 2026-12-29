// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

// A HashiCorp memberlist node for interoperability tests against the Zig port.
//
//	go run . -name go-a -bind 127.0.0.1:7001 [-join 127.0.0.1:7002] [-key HEX] [-label L]
//	         [-run-for 20s] [-leave-after 10s] [-broadcast msg]
//
// Prints membership events and, at the end, every member and its state.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"time"

	"github.com/hashicorp/memberlist"
)

type events struct{}

func (events) NotifyJoin(n *memberlist.Node)   { fmt.Printf("joined %s %s:%d\n", n.Name, n.Addr, n.Port) }
func (events) NotifyLeave(n *memberlist.Node)  { fmt.Printf("left %s (%v)\n", n.Name, stateName(n.State)) }
func (events) NotifyUpdate(n *memberlist.Node) { fmt.Printf("updated %s meta=%q\n", n.Name, n.Meta) }

type delegate struct {
	queue *memberlist.TransmitLimitedQueue
}

func (d *delegate) NodeMeta(limit int) []byte { return []byte("lang=go") }
func (d *delegate) NotifyMsg(b []byte)        { fmt.Printf("user message: %s\n", b) }
func (d *delegate) GetBroadcasts(overhead, limit int) [][]byte {
	return d.queue.GetBroadcasts(overhead, limit)
}
func (d *delegate) LocalState(join bool) []byte            { return []byte("go-state") }
func (d *delegate) MergeRemoteState(buf []byte, join bool) { fmt.Printf("remote state: %q join=%v\n", buf, join) }

type broadcast []byte

func (b broadcast) Invalidates(memberlist.Broadcast) bool { return false }
func (b broadcast) Message() []byte                       { return b }
func (b broadcast) Finished()                             {}

func stateName(s memberlist.NodeStateType) string {
	switch s {
	case memberlist.StateAlive:
		return "alive"
	case memberlist.StateSuspect:
		return "suspect"
	case memberlist.StateDead:
		return "dead"
	case memberlist.StateLeft:
		return "left"
	}
	return "unknown"
}

func main() {
	name := flag.String("name", "go-node", "node name")
	bind := flag.String("bind", "127.0.0.1:7001", "bind address")
	join := flag.String("join", "", "address to join")
	key := flag.String("key", "", "hex encryption key")
	label := flag.String("label", "", "packet label")
	runFor := flag.Duration("run-for", 20*time.Second, "how long to run")
	leaveAfter := flag.Duration("leave-after", 0, "leave after this long, then exit")
	message := flag.String("broadcast", "", "user broadcast to send after joining")
	verbose := flag.Bool("v", false, "print memberlist logs")
	flag.Parse()

	host, portText, err := net.SplitHostPort(*bind)
	if err != nil {
		log.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)

	config := memberlist.DefaultLocalConfig()
	config.Name = *name
	config.BindAddr = host
	config.BindPort = port
	config.AdvertiseAddr = host
	config.AdvertisePort = port
	config.Events = events{}
	config.Label = *label
	if !*verbose {
		config.LogOutput = io.Discard
	}
	if *key != "" {
		bytes, err := hex.DecodeString(*key)
		if err != nil {
			log.Fatal(err)
		}
		config.SecretKey = bytes
	}
	d := &delegate{}
	config.Delegate = d

	list, err := memberlist.Create(config)
	if err != nil {
		log.Fatal(err)
	}
	d.queue = &memberlist.TransmitLimitedQueue{NumNodes: list.NumMembers, RetransmitMult: 3}
	if *join != "" {
		count, err := list.Join([]string{*join})
		fmt.Printf("join completed: %d err=%v\n", count, err)
	}
	if *message != "" {
		time.Sleep(2 * time.Second)
		d.queue.QueueBroadcast(broadcast(append([]byte{}, *message...)))
	}

	if *leaveAfter > 0 {
		time.Sleep(*leaveAfter)
		fmt.Printf("leave: %v\n", list.Leave(5*time.Second))
		list.Shutdown()
		os.Exit(0)
	}
	time.Sleep(*runFor)

	var lines []string
	for _, n := range list.Members() {
		lines = append(lines, fmt.Sprintf("%s=%s", n.Name, stateName(n.State)))
	}
	sort.Strings(lines)
	fmt.Printf("final members: %v (health %d)\n", lines, list.GetHealthScore())
	list.Shutdown()
}
