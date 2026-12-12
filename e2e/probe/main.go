// Command probe is the e2e suite's only tool inside the containers: the targets (an echo
// server for TCP and UDP and a small HTTP server) and the checks the tests run from any
// container. It is a static binary, and knows nothing of chisel.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: probe serve|ips|dial|tcp|udp|http|socks-tcp|socks-udp|socks-http|http-connect|http-connect-get|with-tun|ping|observe|send|hole|train|sink|blast ...")
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "ips":
		err = ips()
	case "dial":
		err = check(args, dialOnce)
	case "tcp":
		err = check(args, tcpOnce)
	case "udp":
		err = check(args, udpOnce)
	case "http":
		err = check(args, httpOnce)
	case "socks-tcp":
		err = check(args, socksTCPOnce)
	case "socks-udp":
		err = check(args, socksUDPOnce)
	case "socks-http":
		err = check(args, socksHTTPOnce)
	case "http-connect":
		err = check(args, httpConnectOnce(false))
	case "http-connect-get":
		err = check(args, httpConnectOnce(true))
	case "with-tun":
		err = withTun(args)
	case "ping":
		err = pingCmd(args)
	case "observe":
		err = observe(args)
	case "send":
		err = send(args)
	case "hole":
		err = hole(args)
	case "train":
		err = train(args)
	case "sink":
		err = sink(args)
	case "blast":
		err = blast(args)
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "probe:", msg)
	os.Exit(1)
}

// serve NAME: an echo server on TCP 7000 and UDP 7001 that prefixes every reply with
// "NAME:", and an HTTP server on 8000 that answers its name, so a check shows which target
// answered.
func serve(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: probe serve NAME")
	}
	name := args[0]
	tcp, err := net.Listen("tcp", ":7000")
	if err != nil {
		return err
	}
	udp, err := net.ListenPacket("udp", ":7001")
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						c.Write(append([]byte(name+":"), buf[:n]...))
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			udp.WriteTo(append([]byte(name+":"), buf[:n]...), from)
		}
	}()
	return http.ListenAndServe(":8000", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, name)
	}))
}

// ips prints this container's non-loopback IPv4 addresses, one per line.
func ips() error {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			fmt.Println(n.IP)
		}
	}
	return nil
}

// check runs once() until it succeeds or -wait is over (a tunnel takes a moment to come up).
// Its arguments: [-wait 10s] [-expect NAME] ARGS..., where NAME is the target that must answer.
func check(args []string, once func(args []string, expect string) error) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	wait := fs.Duration("wait", 10*time.Second, "how long to retry")
	expect := fs.String("expect", "", "the name of the target that must answer")
	fs.Parse(args)
	deadline := time.Now().Add(*wait)
	for {
		err := once(fs.Args(), *expect)
		if err == nil {
			fmt.Println("ok")
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

const ping = "ping"

func want(expect string) string { return expect + ":" + ping }

// dial ADDR: a TCP connection opens (nothing is said on it).
func dialOnce(args []string, _ string) error {
	if len(args) != 1 {
		return errors.New("usage: probe dial ADDR")
	}
	c, err := net.DialTimeout("tcp", args[0], 2*time.Second)
	if err != nil {
		return err
	}
	return c.Close()
}

func tcpOnce(args []string, expect string) error {
	if len(args) != 1 {
		return errors.New("usage: probe tcp [-expect NAME] ADDR")
	}
	c, err := net.DialTimeout("tcp", args[0], 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	return echoed(c, expect)
}

func echoed(c net.Conn, expect string) error {
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(ping)); err != nil {
		return err
	}
	got := make([]byte, len(want(expect)))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if string(got) != want(expect) {
		return fmt.Errorf("got %q, want %q", got, want(expect))
	}
	return nil
}

func udpOnce(args []string, expect string) error {
	if len(args) != 1 {
		return errors.New("usage: probe udp [-expect NAME] ADDR")
	}
	c, err := net.Dial("udp", args[0])
	if err != nil {
		return err
	}
	defer c.Close()
	return echoed(c, expect)
}

func httpOnce(args []string, expect string) error {
	if len(args) != 1 {
		return errors.New("usage: probe http [-expect NAME] ADDR")
	}
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + args[0] + "/")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != expect {
		return fmt.Errorf("got %q, want %q", body, expect)
	}
	return nil
}

// address is host as a SOCKS5 address: an IPv4 literal as itself (type 1), anything else as a
// name for the proxy to resolve (type 3).
func address(host string) []byte {
	if ip := net.ParseIP(host).To4(); ip != nil {
		return append([]byte{1}, ip...)
	}
	return append([]byte{3, byte(len(host))}, host...)
}

// socksConnect opens a SOCKS5 session to proxy and sends cmd for host:port, the name left to
// the proxy to resolve: it returns the control connection and the reply's bound address.
func socksConnect(proxy string, cmd byte, host string, port uint16) (net.Conn, *net.UDPAddr, error) {
	c, err := net.DialTimeout("tcp", proxy, 2*time.Second)
	if err != nil {
		return nil, nil, err
	}
	c.SetDeadline(time.Now().Add(4 * time.Second))
	fail := func(err error) (net.Conn, *net.UDPAddr, error) { c.Close(); return nil, nil, err }
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil || sel != [2]byte{5, 0} {
		return fail(fmt.Errorf("socks method reply %v: %v", sel, err))
	}
	req := append([]byte{5, cmd, 0}, address(host)...)
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return fail(err)
	}
	if head[1] != 0 {
		return fail(fmt.Errorf("socks reply code %d", head[1]))
	}
	var ip net.IP
	switch head[3] {
	case 1:
		ip = make(net.IP, 4)
	case 4:
		ip = make(net.IP, 16)
	default:
		return fail(fmt.Errorf("socks reply address type %d", head[3]))
	}
	var tail [2]byte
	if _, err := io.ReadFull(c, ip); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(c, tail[:]); err != nil {
		return fail(err)
	}
	c.SetDeadline(time.Time{})
	return c, &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(tail[:]))}, nil
}

// hostPort splits HOST:PORT; the port must fit 16 bits.
func hostPort(s string) (string, uint16, error) {
	host, p, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	return host, uint16(port), err
}

func socksTCPOnce(args []string, expect string) error {
	if len(args) != 2 {
		return errors.New("usage: probe socks-tcp [-expect NAME] PROXY HOST:PORT")
	}
	host, port, err := hostPort(args[1])
	if err != nil {
		return err
	}
	c, _, err := socksConnect(args[0], 1, host, port)
	if err != nil {
		return err
	}
	defer c.Close()
	return echoed(c, expect)
}

// get asks c for the HTTP server behind it, which must answer as target `expect`.
func get(c net.Conn, host, expect string) error {
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", host); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != expect {
		return fmt.Errorf("got %q, want %q", body, expect)
	}
	return nil
}

func socksHTTPOnce(args []string, expect string) error {
	if len(args) != 2 {
		return errors.New("usage: probe socks-http [-expect NAME] PROXY HOST:PORT")
	}
	host, port, err := hostPort(args[1])
	if err != nil {
		return err
	}
	c, _, err := socksConnect(args[0], 1, host, port)
	if err != nil {
		return err
	}
	defer c.Close()
	return get(c, args[1], expect)
}

// httpConnectOnce is the check for an HTTP proxy's CONNECT: the tunnel to HOST:PORT must open
// (a refusal is an error naming the proxy's status), and then the target answers an echo, or
// with `getPage` an HTTP request.
func httpConnectOnce(getPage bool) func(args []string, expect string) error {
	return func(args []string, expect string) error {
		if len(args) != 2 {
			return errors.New("usage: probe http-connect[-get] [-expect NAME] PROXY HOST:PORT")
		}
		c, err := net.DialTimeout("tcp", args[0], 2*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := fmt.Fprintf(c, "CONNECT %[1]s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", args[1]); err != nil {
			return err
		}
		r := bufio.NewReader(c)
		resp, err := http.ReadResponse(r, &http.Request{Method: "CONNECT"})
		if err != nil {
			return err
		}
		if resp.StatusCode != 200 {
			return fmt.Errorf("proxy answered %s", resp.Status)
		}
		if getPage {
			return get(bufferedConn{c, r}, args[1], expect)
		}
		return echoed(bufferedConn{c, r}, expect)
	}
}

// bufferedConn reads through r, which may already hold bytes of the stream.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func socksUDPOnce(args []string, expect string) error {
	if len(args) != 2 {
		return errors.New("usage: probe socks-udp [-expect NAME] PROXY HOST:PORT")
	}
	host, port, err := hostPort(args[1])
	if err != nil {
		return err
	}
	control, relay, err := socksConnect(args[0], 3, "0.0.0.0", 0)
	if err != nil {
		return err
	}
	defer control.Close()
	if relay.IP.IsUnspecified() {
		proxyHost, _, _ := net.SplitHostPort(args[0])
		relay.IP = net.ParseIP(proxyHost)
	}
	u, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		return err
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(3 * time.Second))
	pkt := append([]byte{0, 0, 0}, address(host)...)
	pkt = binary.BigEndian.AppendUint16(pkt, port)
	pkt = append(pkt, ping...)
	if _, err := u.Write(pkt); err != nil {
		return err
	}
	buf := make([]byte, 65535)
	n, err := u.Read(buf)
	if err != nil {
		return err
	}
	// The reply carries the sender's address in front of the payload.
	if n < 10 || !bytes.Equal(buf[:3], []byte{0, 0, 0}) {
		return fmt.Errorf("short or malformed socks udp reply %q", buf[:n])
	}
	skip := map[byte]int{1: 4 + 4 + 2, 4: 4 + 16 + 2}[buf[3]]
	if buf[3] == 3 {
		skip = 4 + 1 + int(buf[4]) + 2
	}
	if skip == 0 || skip > n {
		return fmt.Errorf("malformed socks udp reply %q", buf[:n])
	}
	if got := string(buf[skip:n]); got != want(expect) {
		return fmt.Errorf("got %q, want %q", got, want(expect))
	}
	return nil
}
