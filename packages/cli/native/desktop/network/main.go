// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.

// A two-node link. Only DHCP and a TCP listener exist on this stack. There
// is no forwarding, resolver, device on the host LAN or Internet dialer.
package main

import (
	"context"
	"io"
	"log"
	"net"
	"os"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var gateway = net.IPv4(192, 0, 2, 1).To4()
var guest = net.IPv4(192, 0, 2, 2).To4()

func link(addr net.IP, mac tcpip.LinkAddress) (*stack.Stack, *channel.Endpoint) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	wire := channel.New(256, 1514, mac)
	if err := s.CreateNIC(1, ethernet.New(wire)); err != nil {
		panic(err)
	}
	local := tcpip.AddressWithPrefix{Address: tcpip.AddrFromSlice(addr), PrefixLen: 24}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: local}, stack.AddressProperties{}); err != nil {
		panic(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: local.Subnet(), NIC: 1}, {Destination: tcpip.AddrFrom4([4]byte{255, 255, 255, 255}).WithPrefix().Subnet(), NIC: 1}})
	return s, wire
}

func lease(raw []byte) []byte {
	d, err := dhcpv4.FromBytes(raw)
	if err != nil || d.OpCode != dhcpv4.OpcodeBootRequest {
		return nil
	}
	var typ dhcpv4.MessageType
	switch d.MessageType() {
	case dhcpv4.MessageTypeDiscover:
		typ = dhcpv4.MessageTypeOffer
	case dhcpv4.MessageTypeRequest:
		typ = dhcpv4.MessageTypeAck
	default:
		return nil
	}
	reply, err := dhcpv4.NewReplyFromRequest(d, dhcpv4.WithMessageType(typ), dhcpv4.WithYourIP(guest),
		dhcpv4.WithServerIP(gateway), dhcpv4.WithOption(dhcpv4.OptServerIdentifier(gateway)), dhcpv4.WithNetmask(net.CIDRMask(24, 32)), dhcpv4.WithLeaseTime(86400))
	if err != nil {
		return nil
	}
	return reply.ToBytes()
}

func dhcp(s *stack.Stack) {
	var q waiter.Queue
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &q)
	if err != nil {
		panic(err)
	}
	ep.SocketOptions().SetBroadcast(true)
	if err := ep.Bind(tcpip.FullAddress{NIC: 1, Port: 67}); err != nil {
		panic(err)
	}
	c := gonet.NewUDPConn(&q, ep)
	defer c.Close()
	buf := make([]byte, 1500)
	for {
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		if reply := lease(buf[:n]); reply != nil {
			c.WriteTo(reply, &net.UDPAddr{IP: net.IPv4bcast, Port: 68})
		}
	}
}

func relay(conn net.Conn, path string) {
	defer conn.Close()
	upstream, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	go func() { io.Copy(upstream, conn); upstream.Close() }()
	io.Copy(conn, upstream)
}

func listen(s *stack.Stack, path string) net.Listener {
	l, err := gonet.ListenTCP(s, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(gateway), Port: 8080}, ipv4.ProtocolNumber)
	if err != nil {
		panic(err)
	}
	active := make(chan struct{}, 48)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			select {
			case active <- struct{}{}:
				go func() { defer func() { <-active }(); relay(c, path) }()
			default:
				c.Close()
			}
		}
	}()
	return l
}

func inject(wire *channel.Endpoint, data []byte) {
	if len(data) < 14 || len(data) > 1514 {
		return
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
	wire.InjectInbound(0, p)
	p.DecRef()
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("Expected private socket path")
	}
	parent := os.Getppid()
	go func() {
		for range time.Tick(time.Second) {
			if os.Getppid() != parent || parent == 1 {
				os.Exit(0)
			}
		}
	}()
	s, wire := link(gateway, "\x02\x53\x56\x00\x00\x01")
	defer s.Close()
	go dhcp(s)
	defer listen(s, os.Args[1]).Close()
	go func() {
		for {
			p := wire.ReadContext(context.Background())
			if p == nil {
				return
			}
			v := p.ToView()
			_, err := os.Stdin.Write(v.AsSlice())
			v.Release()
			p.DecRef()
			if err != nil {
				os.Exit(1)
			}
		}
	}()
	for {
		b := make([]byte, 1515)
		n, err := os.Stdin.Read(b)
		if err != nil {
			return
		}
		inject(wire, b[:n])
	}
}
