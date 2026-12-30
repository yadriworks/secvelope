// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
package main

import (
	"context"
	"github.com/insomniacslk/dhcp/dhcpv4"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestLease(t *testing.T) {
	for mt, expected := range map[dhcpv4.MessageType]dhcpv4.MessageType{
		dhcpv4.MessageTypeDiscover: dhcpv4.MessageTypeOffer, dhcpv4.MessageTypeRequest: dhcpv4.MessageTypeAck} {
		d, err := dhcpv4.NewDiscovery(net.HardwareAddr{2, 83, 86, 0, 0, 2}, dhcpv4.WithMessageType(mt))
		if err != nil {
			t.Fatal(err)
		}
		reply, err := dhcpv4.FromBytes(lease(d.ToBytes()))
		if err != nil || reply.MessageType() != expected || !reply.YourIPAddr.Equal(guest) || !reply.ServerIdentifier().Equal(gateway) || len(reply.Router()) > 0 || len(reply.DNS()) > 0 {
			t.Fatal("unexpected lease", err)
		}
	}
}

func cable(ctx context.Context, from, to *channel.Endpoint) {
	for {
		p := from.ReadContext(ctx)
		if p == nil {
			return
		}
		v := p.ToView()
		inject(to, append([]byte{}, v.AsSlice()...))
		v.Release()
		p.DecRef()
	}
}

func TestPrivateLink(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sv-link-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := dir + "/host"
	echo, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	a, src := link(gateway, "\x02\x53\x56\x00\x00\x01")
	b, dst := link(guest, "\x02\x53\x56\x00\x00\x02")
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	go cable(ctx, src, dst)
	go cable(ctx, dst, src)
	defer listen(a, socket).Close()
	dial := func(ip net.IP, port uint16) (net.Conn, error) {
		return gonet.DialContextTCP(ctx, b, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ip.To4()), Port: port}, ipv4.ProtocolNumber)
	}
	c, err := dial(gateway, 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte("test"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "test" {
		t.Fatal(err)
	}
	if _, err := dial(gateway, 443); err == nil {
		t.Fatal("unexpected listener")
	}
	if _, err := dial(net.IPv4(203, 0, 113, 1), 443); err == nil {
		t.Fatal("unexpected route")
	}
}

// Run the real endpoint against a private socket pair like the one handed
// to Virtualization.framework. A new guest begins with no assigned address.
func TestDatagramDHCP(t *testing.T) {
	if os.Getenv("SECV_TEST_DHCP") == "1" {
		os.Args = []string{"test", "/unused"}
		main()
		return
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	parent := os.NewFile(uintptr(fds[0]), "parent")
	child := os.NewFile(uintptr(fds[1]), "child")
	defer parent.Close()
	defer child.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDatagramDHCP$")
	cmd.Stdin = child
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), "SECV_TEST_DHCP=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait() }()
	mac := net.HardwareAddr{2, 83, 86, 0, 0, 2}
	d, err := dhcpv4.NewDiscovery(mac)
	if err != nil {
		t.Fatal(err)
	}
	data := d.ToBytes()
	b := make([]byte, 42+len(data))
	copy(b, []byte{255, 255, 255, 255, 255, 255})
	copy(b[6:], mac)
	b[12] = 8
	ip := header.IPv4(b[14:])
	ip.Encode(&header.IPv4Fields{TTL: 64, Protocol: 17, TotalLength: uint16(len(b) - 14), SrcAddr: tcpip.AddrFrom4([4]byte{}), DstAddr: tcpip.AddrFromSlice(net.IPv4bcast.To4())})
	ip.SetChecksum(^ip.CalculateChecksum())
	header.UDP(b[34:]).Encode(&header.UDPFields{SrcPort: 68, DstPort: 67, Length: uint16(len(data) + 8)})
	copy(b[42:], data)
	c, err := net.FileConn(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 1514)
	for i := 0; i < 6; i++ {
		c.SetDeadline(time.Now().Add(400 * time.Millisecond))
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		n, err := c.Read(buf)
		if err != nil || n < 42 {
			continue
		}
		offer, err := dhcpv4.FromBytes(buf[42:n])
		if err == nil && offer.MessageType() == dhcpv4.MessageTypeOffer && offer.TransactionID == d.TransactionID {
			return
		}
	}
	t.Fatal("guest received no DHCP offer")
}
