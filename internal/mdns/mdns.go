// Package mdns copies multicast DNS between networks, so that a phone finds a
// printer or a TV in a different network.
package mdns

import (
	"context"
	"log"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

var group = net.IPv4(224, 0, 0, 251)

const (
	port     = 5353
	maxRate  = 200 // packets in a second, a limit against a loop
	waitTime = 15 * time.Second
)

type iface struct {
	name string
	conn *net.UDPConn
	ips  map[string]bool
}

// Run copies the packets until ctx stops. A device can appear later.
func Run(ctx context.Context, devs []string) {
	told := false
	for ctx.Err() == nil {
		err := run(ctx, devs)
		if ctx.Err() == nil && err != nil && !told {
			log.Printf("mDNS: %v", err)
			told = true
		}
		select {
		case <-ctx.Done():
		case <-time.After(waitTime):
		}
	}
}

func open(dev string) (*iface, error) {
	i, err := net.InterfaceByName(dev)
	if err != nil {
		return nil, err
	}
	n := &iface{name: dev, ips: map[string]bool{}}
	as, err := i.Addrs()
	if err != nil {
		return nil, err
	}
	var first [4]byte
	for _, a := range as {
		if p, ok := a.(*net.IPNet); ok && p.IP.To4() != nil {
			if len(n.ips) == 0 {
				copy(first[:], p.IP.To4())
			}
			n.ips[p.IP.String()] = true
		}
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var e error
		err := c.Control(func(fd uintptr) {
			f := int(fd)
			mreq := &syscall.IPMreqn{Multiaddr: [4]byte{224, 0, 0, 251}, Ifindex: int32(i.Index)}
			for _, set := range []func() error{
				func() error { return syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1) },
				func() error { return syscall.SetsockoptString(f, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev) },
				func() error { return syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq) },
				func() error { return syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, mreq) },
				func() error { return syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0) },
				func() error { return syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 255) },
			} {
				if e = os.NewSyscallError("setsockopt", set()); e != nil {
					return
				}
			}
		})
		if err != nil {
			return err
		}
		return e
	}}
	c, err := lc.ListenPacket(context.Background(), "udp4", "224.0.0.251:5353")
	if err != nil {
		return nil, err
	}
	n.conn = c.(*net.UDPConn)
	return n, nil
}

func run(ctx context.Context, devs []string) error {
	var all []*iface
	defer func() {
		for _, i := range all {
			i.conn.Close()
		}
	}()
	own := map[string]bool{}
	for _, d := range devs {
		i, err := open(d)
		if err != nil {
			return err
		}
		all = append(all, i)
		for ip := range i.ips {
			own[ip] = true
		}
	}
	log.Printf("mDNS: share between %q", devs)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, len(all))
	for _, in := range all {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 9000)
			count, second := 0, time.Now()
			for {
				n, from, err := in.conn.ReadFromUDP(buf)
				if err != nil {
					errs <- err
					return
				}
				if own[from.IP.String()] {
					continue
				}
				if time.Since(second) > time.Second {
					count, second = 0, time.Now()
				}
				if count++; count > maxRate {
					continue
				}
				for _, out := range all {
					if out != in {
						out.conn.WriteToUDP(buf[:n], &net.UDPAddr{IP: group, Port: port})
					}
				}
			}
		}()
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	for _, i := range all {
		i.conn.Close()
	}
	wg.Wait()
	return err
}
