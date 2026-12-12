package main

// The probe's tools for the emulated WAN (docs/e2e-containers.md): a STUN-like observer, a socket
// that holds a NAT mapping open, a datagram train that measures round trips and loss, and a TCP
// source and sink that measure goodput.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// observe [-push D] PORT...: UDP servers that answer every datagram with the "ip:port" they saw
// it come from, as a STUN server does. With -push, each sender is sent "late" once more D after
// its datagram, from the same socket, which is a packet from the exact address it sent to.
func observe(args []string) error {
	fs := flag.NewFlagSet("observe", flag.ExitOnError)
	push := fs.Duration("push", 0, "send `late` to each sender this long after answering")
	fs.Parse(args)
	if fs.NArg() == 0 {
		return errors.New("usage: probe observe [-push D] PORT...")
	}
	for _, port := range fs.Args() {
		c, err := net.ListenPacket("udp", ":"+port)
		if err != nil {
			return err
		}
		go func() {
			buf := make([]byte, 2048)
			for {
				_, from, err := c.ReadFrom(buf)
				if err != nil {
					return
				}
				c.WriteTo([]byte(from.String()), from)
				if *push > 0 {
					time.AfterFunc(*push, func() { c.WriteTo([]byte("late"), from) })
				}
			}
		}()
	}
	select {}
}

// send -src PORT DST MSG: one datagram from a fixed source port, and no wait for an answer.
func send(args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	src := fs.Int("src", 0, "source port")
	fs.Parse(args)
	if fs.NArg() != 2 {
		return errors.New("usage: probe send [-src PORT] DST MSG")
	}
	dst, err := net.ResolveUDPAddr("udp", fs.Arg(0))
	if err != nil {
		return err
	}
	c, err := net.ListenUDP("udp", &net.UDPAddr{Port: *src})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.WriteToUDP([]byte(fs.Arg(1)), dst)
	return err
}

// hole -src PORT -listen D DST...: from one socket on PORT, says hello to each DST (an observer)
// and prints `mapped DST ADDR` for the address the observer saw, then `READY`, then `inbound
// FROM PAYLOAD` for every datagram that reaches the socket until D is over. It is a host that
// holds a NAT mapping open and shows who can send through it.
func hole(args []string) error {
	fs := flag.NewFlagSet("hole", flag.ExitOnError)
	src := fs.Int("src", 0, "source port")
	listen := fs.Duration("listen", 5*time.Second, "how long to listen")
	fs.Parse(args)
	if fs.NArg() == 0 {
		return errors.New("usage: probe hole -src PORT [-listen D] DST...")
	}
	c, err := net.ListenUDP("udp", &net.UDPAddr{Port: *src})
	if err != nil {
		return err
	}
	defer c.Close()
	asked := map[string]bool{}
	for _, d := range fs.Args() {
		dst, err := net.ResolveUDPAddr("udp", d)
		if err != nil {
			return err
		}
		asked[dst.String()] = true
		if _, err := c.WriteToUDP([]byte("hello"), dst); err != nil {
			return err
		}
	}
	end := time.Now().Add(*listen)
	c.SetReadDeadline(end)
	answered, buf := 0, make([]byte, 2048)
	for {
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			return nil // the listening time is over
		}
		payload := string(buf[:n])
		if answered < len(asked) && payload != "late" && asked[from.String()] {
			fmt.Println("mapped", from, payload)
			if answered++; answered == len(asked) {
				fmt.Println("READY")
			}
			continue
		}
		fmt.Println("inbound", from, payload)
	}
}

// train [-n N] [-interval D] [-wait D] DST: sends N datagrams to a `probe serve` UDP echo, D
// apart, waits for the stragglers, and prints one line: sent, received (duplicates counted once),
// duplicates, overtaking (see countArrivals) and the median round trip in microseconds.
func train(args []string) error {
	fs := flag.NewFlagSet("train", flag.ExitOnError)
	n := fs.Int("n", 20, "datagrams to send")
	interval := fs.Duration("interval", 100*time.Millisecond, "time between datagrams")
	wait := fs.Duration("wait", 2*time.Second, "how long to wait for the last answers")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: probe train [-n N] [-interval D] [-wait D] DST")
	}
	c, err := net.Dial("udp", fs.Arg(0))
	if err != nil {
		return err
	}
	defer c.Close()
	sentAt := make([]time.Time, *n)
	rtt := make(chan [2]int64, *n*4)
	go func() {
		buf := make([]byte, 2048)
		for {
			k, err := c.Read(buf)
			if err != nil {
				return
			}
			now := time.Now()
			if i := strings.Index(string(buf[:k]), "seq:"); i >= 0 {
				if seq, err := strconv.Atoi(string(buf[i+4 : k])); err == nil && seq >= 0 && seq < *n {
					rtt <- [2]int64{int64(seq), now.Sub(sentAt[seq]).Microseconds()}
				}
			}
		}
	}()
	for i := 0; i < *n; i++ {
		sentAt[i] = time.Now()
		if _, err := c.Write([]byte("seq:" + strconv.Itoa(i))); err != nil {
			return err
		}
		time.Sleep(*interval)
	}
	seen := map[int64]int64{}
	var arrivals []int
	deadline := time.After(*wait)
collect:
	for {
		// Once every datagram is answered, only copies can still be on their way.
		var quiet <-chan time.Time
		if len(seen) == *n {
			quiet = time.After(500 * time.Millisecond)
		}
		select {
		case r := <-rtt:
			arrivals = append(arrivals, int(r[0]))
			if _, dup := seen[r[0]]; !dup {
				seen[r[0]] = r[1]
			}
		case <-quiet:
			break collect
		case <-deadline:
			break collect
		}
	}
	var all []int64
	for _, us := range seen {
		all = append(all, us)
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	var median int64
	if len(all) > 0 {
		median = all[len(all)/2]
	}
	received, duplicates, overtaking := countArrivals(arrivals)
	fmt.Printf("sent=%d received=%d duplicates=%d overtaking=%d median_us=%d\n",
		*n, received, duplicates, overtaking, median)
	return nil
}

// countArrivals reads the sequence numbers in the order their answers came: received is the
// datagrams answered, duplicates the answers beyond a datagram's first, and overtaking the
// datagrams whose first answer came before that of one sent earlier, which is what netem's
// reordering does to the datagrams it sends at once.
func countArrivals(arrivals []int) (received, duplicates, overtaking int) {
	first := make([]int, 0, len(arrivals))
	seen := map[int]bool{}
	for _, seq := range arrivals {
		if seen[seq] {
			duplicates++
			continue
		}
		seen[seq] = true
		first = append(first, seq)
	}
	for i, least := len(first)-1, math.MaxInt; i >= 0; i-- {
		if first[i] > least {
			overtaking++
		}
		least = min(least, first[i])
	}
	return len(first), duplicates, overtaking
}

// sink PORT: accepts one TCP connection, reads it to the end and prints how many bytes came and
// the goodput in kbit/s from its first byte to its last.
func sink(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: probe sink PORT")
	}
	l, err := net.Listen("tcp", ":"+args[0])
	if err != nil {
		return err
	}
	c, err := l.Accept()
	if err != nil {
		return err
	}
	defer c.Close()
	var total int64
	var first, last time.Time
	buf := make([]byte, 64*1024)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			if total == 0 {
				first = time.Now()
			}
			total += int64(n)
			last = time.Now()
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	kbit := int64(0)
	if d := last.Sub(first); d > 0 {
		kbit = total * 8 / 1000 * int64(time.Second) / int64(d)
	}
	fmt.Printf("bytes=%d kbit=%d\n", total, kbit)
	return nil
}

// blast [-d D] DST: writes to a TCP connection as fast as it takes it for D, then closes.
func blast(args []string) error {
	fs := flag.NewFlagSet("blast", flag.ExitOnError)
	d := fs.Duration("d", 3*time.Second, "how long to send")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: probe blast [-d D] DST")
	}
	c, err := net.Dial("tcp", fs.Arg(0))
	if err != nil {
		return err
	}
	defer c.Close()
	chunk := make([]byte, 32*1024)
	for end := time.Now().Add(*d); time.Now().Before(end); {
		if _, err := c.Write(chunk); err != nil {
			return err
		}
	}
	return nil
}
