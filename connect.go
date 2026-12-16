package socks5

import (
	"io"
	"log"
	"net"
)

// Connect remote conn which u want to connect with your dialer
// Error or OK both replied.
// If dialTCP is nil, the package-level DialTCP is used.
func (r *Request) Connect(w io.Writer, dialTCP func(network, laddr, raddr string) (net.Conn, error)) (net.Conn, error) {
	if dialTCP == nil {
		dialTCP = DialTCP
	}
	if Debug {
		log.Println("Call:", r.Address())
	}
	rc, err := dialTCP("tcp", "", r.Address())
	if err != nil {
		var p *Reply
		if r.Atyp == ATYPIPv4 || r.Atyp == ATYPDomain {
			p = NewReply(RepHostUnreachable, ATYPIPv4, []byte{0x00, 0x00, 0x00, 0x00}, []byte{0x00, 0x00})
		} else {
			p = NewReply(RepHostUnreachable, ATYPIPv6, []byte(net.IPv6zero), []byte{0x00, 0x00})
		}
		if _, err := p.WriteTo(w); err != nil {
			return nil, err
		}
		return nil, err
	}

	a, addr, port, err := ParseAddress(rc.LocalAddr().String())
	if err != nil {
		rc.Close()
		var p *Reply
		if r.Atyp == ATYPIPv4 || r.Atyp == ATYPDomain {
			p = NewReply(RepHostUnreachable, ATYPIPv4, []byte{0x00, 0x00, 0x00, 0x00}, []byte{0x00, 0x00})
		} else {
			p = NewReply(RepHostUnreachable, ATYPIPv6, []byte(net.IPv6zero), []byte{0x00, 0x00})
		}
		if _, err := p.WriteTo(w); err != nil {
			return nil, err
		}
		return nil, err
	}
	if a == ATYPDomain {
		addr = addr[1:]
	}
	p := NewReply(RepSuccess, a, addr, port)
	if _, err := p.WriteTo(w); err != nil {
		rc.Close()
		return nil, err
	}

	return rc, nil
}
