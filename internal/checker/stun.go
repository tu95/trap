package checker

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

const stunMagicCookie = 0x2112A442

// UDPLeakReport holds RFC 5389 STUN UDP leak detection results (terminal equivalent of WebRTC UDP leak check).
type UDPLeakReport struct {
	Leaked   bool     `json:"leaked"`
	Status   string   `json:"status"`
	PublicIP string   `json:"public_ip,omitempty"`
	AllIPs   []string `json:"all_ips,omitempty"`
	Country  string   `json:"country,omitempty"`
	CC       string   `json:"country_code,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// CheckSTUNLeak sends RFC 5389 STUN Binding Requests over UDP to Google & Cloudflare STUN servers
// and compares discovered public UDP exit IP(s) against the Claude exit IP.
func CheckSTUNLeak(ctx context.Context, client *http.Client, claudeIP string) *UDPLeakReport {
	stunServers := []string{
		"stun.l.google.com:19302",
		"stun.cloudflare.com:3478",
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		seen = make(map[string]bool)
		ips  []string
	)

	for _, addr := range stunServers {
		wg.Add(1)
		go func(server string) {
			defer wg.Done()
			ip, err := stunDiscoverUDP4(ctx, server)
			if err != nil || ip == "" {
				return
			}
			mu.Lock()
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
			mu.Unlock()
		}(addr)
	}
	wg.Wait()

	rep := &UDPLeakReport{AllIPs: ips}

	var publicIPs []string
	for _, ip := range ips {
		if !IsIPv6(ip) && !IsPrivateIP(ip) {
			publicIPs = append(publicIPs, ip)
		}
	}

	if len(ips) == 0 {
		rep.Status = "UDP 被禁用或无响应 (无泄露)"
		return rep
	}
	if len(publicIPs) == 0 {
		rep.Status = "未检测到公网 UDP 泄露"
		return rep
	}

	// Same rule as ip.net.coffee/claude/: ANY public UDP IP differing from Claude exit IP = leak.
	var leakIP string
	if claudeIP != "" {
		for _, ip := range publicIPs {
			if ip != claudeIP {
				leakIP = ip
				break
			}
		}
	}

	showIP := publicIPs[0]
	if leakIP != "" {
		showIP = leakIP
		rep.Leaked = true
		rep.Status = "可能泄露 (UDP 出口与 Claude 出口不一致)"
	} else {
		rep.Status = "未检测到泄露"
	}
	rep.PublicIP = showIP

	if g := FetchGeoInfo(ctx, client, showIP); g != nil {
		rep.Country = g.Country
		rep.CC = g.CountryCode
	}
	return rep
}

func stunDiscoverUDP4(ctx context.Context, serverAddr string) (string, error) {
	dialer := &net.Dialer{Timeout: 2500 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "udp4", serverAddr)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	// Build 20-byte RFC 5389 STUN Binding Request
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(req[2:4], 0x0000) // Message Length = 0
	binary.BigEndian.PutUint32(req[4:8], stunMagicCookie)
	if _, err := rand.Read(req[8:20]); err != nil {
		return "", err
	}

	if _, err := conn.Write(req); err != nil {
		return "", err
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}
	if n < 20 {
		return "", fmt.Errorf("short STUN response")
	}
	msgType := binary.BigEndian.Uint16(buf[0:2])
	if msgType != 0x0101 { // Binding Success Response
		return "", fmt.Errorf("unexpected STUN type 0x%04x", msgType)
	}
	msgLen := int(binary.BigEndian.Uint16(buf[2:4]))
	if 20+msgLen > n {
		msgLen = n - 20
	}

	// Walk STUN attributes
	offset := 20
	end := 20 + msgLen
	for offset+4 <= end {
		attrType := binary.BigEndian.Uint16(buf[offset : offset+2])
		attrLen := int(binary.BigEndian.Uint16(buf[offset+2 : offset+4]))
		offset += 4
		if offset+attrLen > end {
			break
		}
		val := buf[offset : offset+attrLen]

		// 0x0020 XOR-MAPPED-ADDRESS, 0x0001 MAPPED-ADDRESS
		if (attrType == 0x0020 || attrType == 0x0001) && attrLen >= 8 {
			family := val[1]
			if family == 0x01 { // IPv4
				var ipBytes [4]byte
				if attrType == 0x0020 {
					raw := binary.BigEndian.Uint32(val[4:8]) ^ stunMagicCookie
					binary.BigEndian.PutUint32(ipBytes[:], raw)
				} else {
					copy(ipBytes[:], val[4:8])
				}
				return net.IP(ipBytes[:]).String(), nil
			}
		}

		// Attributes are padded to 4-byte boundary
		pad := (4 - (attrLen % 4)) % 4
		offset += attrLen + pad
	}

	return "", fmt.Errorf("no mapped address in STUN response")
}
