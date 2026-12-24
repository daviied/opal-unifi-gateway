package mdns

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Two networks, each with a client in its own network namespace.
func TestShare(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	sh := func(s string) error { return exec.Command("sh", "-c", s).Run() }
	clean := "ip link del ufm1 2>/dev/null; ip link del ufm2 2>/dev/null; ip netns del ufm1 2>/dev/null; ip netns del ufm2 2>/dev/null; true"
	sh(clean)
	defer sh(clean)
	for _, n := range []string{"1", "2"} {
		if err := sh(strings.ReplaceAll("set -e; ip netns add ufmN; ip link add ufmN type veth peer name c netns ufmN; ip addr add 10.231.N.1/24 dev ufmN; ip link set ufmN up; ip -n ufmN addr add 10.231.N.2/24 dev c; ip -n ufmN link set c up; ip -n ufmN route add default via 10.231.N.1", "N", n)); err != nil {
			t.Skipf("no network namespaces: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, []string{"ufm1", "ufm2"})
	time.Sleep(500 * time.Millisecond)
	bin := os.Args[0]
	in := exec.Command("ip", "netns", "exec", "ufm2", bin, "-test.run", "TestHelper")
	in.Env = append(os.Environ(), "MDNS_HELPER=listen")
	var out strings.Builder
	in.Stdout = &out
	if err := in.Start(); err != nil {
		t.Skip(err)
	}
	time.Sleep(700 * time.Millisecond)
	send := exec.Command("ip", "netns", "exec", "ufm1", bin, "-test.run", "TestHelper")
	send.Env = append(os.Environ(), "MDNS_HELPER=send")
	if b, err := send.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	in.Wait()
	if n := strings.Count(out.String(), "GOT hello from 10.231.2.1:5353"); n != 1 {
		t.Errorf("the packet came %d times: %s", n, out.String())
	}
}

func TestHelper(t *testing.T) {
	g := &net.UDPAddr{IP: group, Port: port}
	switch os.Getenv("MDNS_HELPER") {
	case "listen":
		c, err := net.ListenMulticastUDP("udp4", nil, g)
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 100)
		for {
			n, from, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			os.Stdout.WriteString("GOT " + string(b[:n]) + " from " + from.String() + "\n")
		}
	case "send":
		c, err := net.DialUDP("udp4", nil, g)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("hello"))
	default:
		t.Skip("only for TestShare")
	}
}
