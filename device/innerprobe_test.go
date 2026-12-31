/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"golang.org/x/crypto/chacha20poly1305"
)

// ── 测试辅助 ────────────────────────────────────────────────────────────────

func newProbePair(t *testing.T) testPair {
	t.Helper()
	pair := genTestPair(t, false)
	// 一次 ping 完成握手，使双方都有 keypair。
	pair.Send(t, Ping, nil)
	return pair
}

func probePeerOf(t *testing.T, dev *Device) *Peer {
	t.Helper()
	dev.peers.RLock()
	defer dev.peers.RUnlock()
	for _, p := range dev.peers.keyMap {
		return p
	}
	t.Fatal("device has no peer")
	return nil
}

// probePacketV4 构造一个 IPv4 UDP 包（无校验和需求，仅用于路由/hook 解析）。
func probePacketV4(src, dst net.IP, payload []byte) []byte {
	pkt := make([]byte, 20+8+len(payload))
	pkt[0] = 4<<4 | 5 // version 4, IHL 5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	binary.BigEndian.PutUint16(pkt[20:22], 12345)         // src port
	binary.BigEndian.PutUint16(pkt[22:24], ProbeEchoPort) // dst port
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

func probePacketV6(src, dst net.IP, payload []byte) []byte {
	pkt := make([]byte, 40+8+len(payload))
	pkt[0] = 6 << 4 // version 6
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(pkt)-40))
	pkt[6] = 17 // UDP
	pkt[7] = 64 // hop limit
	copy(pkt[8:24], src.To16())
	copy(pkt[24:40], dst.To16())
	binary.BigEndian.PutUint16(pkt[40:42], 12345)
	binary.BigEndian.PutUint16(pkt[42:44], ProbeEchoPort)
	binary.BigEndian.PutUint16(pkt[44:46], uint16(8+len(payload)))
	copy(pkt[48:], payload)
	return pkt
}

// 测试探针端口常量（与 mynavpn wgengine ProbeEchoPort 对齐）。
const ProbeEchoPort = 51930

func waitPoolCount(p *WaitPool) uint32 {
	p.lock.Lock()
	defer p.lock.Unlock()
	return p.count
}

func waitFor(t testing.TB, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", msg)
}

// testEndpoint 是一个最小的 conn.Endpoint 实现（手工 device 测试用）。
type testEndpoint struct{}

func (testEndpoint) ClearSrc()           {}
func (testEndpoint) SrcToString() string { return "" }
func (testEndpoint) DstToString() string { return "127.0.0.1:1" }
func (testEndpoint) DstToBytes() []byte  { return []byte{1} }
func (testEndpoint) DstIP() netip.Addr   { return netip.AddrFrom4([4]byte{127, 0, 0, 1}) }
func (testEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// blockingBind 的 Send 阻塞直到 release 被关闭；Open 不启动接收 routine。
type blockingBind struct {
	release chan struct{}
	sendErr atomic.Int32 // 非 0 时 Send 返回错误
	sends   atomic.Int32
}

func newBlockingBind() *blockingBind {
	return &blockingBind{release: make(chan struct{})}
}

func (b *blockingBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	return nil, 1, nil
}

func (b *blockingBind) Close() error { return nil }

func (b *blockingBind) SetMark(mark uint32) error { return nil }

func (b *blockingBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.sends.Add(1)
	<-b.release
	if b.sendErr.Load() != 0 {
		return errors.New("blockingBind send error")
	}
	return nil
}

func (b *blockingBind) ParseEndpoint(s string) (conn.Endpoint, error) { return nil, nil }

func (b *blockingBind) BatchSize() int { return 1 }

// newManualDevice 创建一个手工 device（指定 bind），配置一个 peer（allowed_ip 1.0.0.2/32），
// 返回 device 与 peer。调用方负责 Close。
func newManualDevice(t *testing.T, bind conn.Bind) (*Device, *Peer) {
	t.Helper()
	tunDev := tuntest.NewChannelTUN()
	// 消费 ChannelTUN 预置的 EventUp，避免 device 在测试替换队列前自动 Up。
	if events := tunDev.TUN().Events(); events != nil {
		select {
		case <-events:
		default:
		}
	}
	dev := NewDevice(tunDev.TUN(), bind, NewLogger(LogLevelError, ""))
	t.Cleanup(dev.Close)
	sk, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerSK, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerPK := peerSK.publicKey()
	if err := dev.SetPrivateKey(sk); err != nil {
		t.Fatal(err)
	}
	cfg := uapiCfg(
		"public_key", hex.EncodeToString(peerPK[:]),
		"replace_allowed_ips", "true",
		"allowed_ip", "1.0.0.2/32",
	)
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	peer := dev.LookupPeer(peerPK)
	if peer == nil {
		t.Fatal("peer not created")
	}
	peer.endpoint.Lock()
	peer.endpoint.val = testEndpoint{}
	peer.endpoint.Unlock()
	return dev, peer
}

// setManualKeypair 给 peer 安装一个新鲜 keypair（仅出站用；receive 用同一 AEAD 即可）。
func setManualKeypair(t *testing.T, peer *Peer, created time.Time) *Keypair {
	t.Helper()
	key := make([]byte, 32)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	kp := &Keypair{
		send:        aead,
		receive:     aead,
		created:     created,
		remoteIndex: 7,
		localIndex:  9,
	}
	peer.keypairs.Lock()
	peer.keypairs.current = kp
	peer.keypairs.Unlock()
	return kp
}

// ── WaitPool.TryGet ─────────────────────────────────────────────────────────

func TestWaitPoolTryGet(t *testing.T) {
	p := NewWaitPool(2, func() any { return new(int) })
	a, ok := p.TryGet()
	if !ok || a == nil {
		t.Fatal("first TryGet failed")
	}
	b, ok := p.TryGet()
	if !ok || b == nil {
		t.Fatal("second TryGet failed")
	}
	if x, ok := p.TryGet(); ok || x != nil {
		t.Fatal("TryGet should fail at max")
	}
	p.Put(a)
	c, ok := p.TryGet()
	if !ok || c == nil {
		t.Fatal("TryGet after Put failed")
	}
	p.Put(b)
	p.Put(c)

	// Get/Put 与 TryGet 混用计数一致（max=2）。
	g := p.Get()
	if x, ok := p.TryGet(); !ok || x == nil {
		t.Fatal("TryGet should succeed when Get holds one of two slots")
	} else {
		p.Put(x)
	}
	if x, ok := p.TryGet(); !ok || x == nil {
		t.Fatal("TryGet should succeed after releasing second slot")
	} else {
		p.Put(x)
	}
	if x, ok := p.TryGet(); !ok || x == nil {
		t.Fatal("TryGet should succeed while Get holds one slot")
	} else {
		p.Put(x)
	}
	g2 := p.Get()
	if x, ok := p.TryGet(); ok || x != nil {
		t.Fatal("TryGet should fail when two slots held")
	}
	p.Put(g)
	p.Put(g2)

	// max == 0：无上限，始终成功。
	u := NewWaitPool(0, func() any { return new(int) })
	for i := 0; i < 4; i++ {
		if x, ok := u.TryGet(); !ok || x == nil {
			t.Fatalf("unbounded TryGet %d failed", i)
		}
	}
}

// ── SendInnerPacket：状态/校验/路由/会话 ─────────────────────────────────────

func TestSendInnerPacketStateErrors(t *testing.T) {
	goroutineLeakCheck(t)
	tunDev := tuntest.NewChannelTUN()
	// 消费初始 EventUp，保持 device 处于 down 状态。
	if events := tunDev.TUN().Events(); events != nil {
		select {
		case <-events:
		default:
		}
	}
	dev := NewDevice(tunDev.TUN(), newBlockingBind(), NewLogger(LogLevelError, ""))
	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("x"))
	if err := dev.SendInnerPacket(pkt); !errors.Is(err, ErrInnerPacketDown) {
		t.Fatalf("expected ErrInnerPacketDown, got %v", err)
	}
	dev.Close()
	if err := dev.SendInnerPacket(pkt); !errors.Is(err, ErrInnerPacketClosed) {
		t.Fatalf("expected ErrInnerPacketClosed, got %v", err)
	}
}

func TestSendInnerPacketValidation(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev := pair[0].dev

	cases := []struct {
		name string
		pkt  []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"unknown version", []byte{0x00, 0x01, 0x02, 0x03}},
		{"ipv4 short", make([]byte, 19)},
		{"ipv4 ihl<5", func() []byte {
			p := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("x"))
			p[0] = 4<<4 | 4
			return p
		}()},
		{"ipv4 ihl>len", func() []byte {
			p := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("x"))
			p[0] = 4<<4 | 15
			return p
		}()},
		{"ipv4 totalLen mismatch", func() []byte {
			p := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("x"))
			binary.BigEndian.PutUint16(p[2:4], uint16(len(p)+1))
			return p
		}()},
		{"ipv4 totalLen < ihl+8", func() []byte {
			p := make([]byte, 20)
			p[0] = 4<<4 | 5
			binary.BigEndian.PutUint16(p[2:4], 20)
			copy(p[12:16], net.IPv4(1, 0, 0, 1).To4())
			copy(p[16:20], net.IPv4(1, 0, 0, 2).To4())
			return p
		}()},
		{"ipv6 short", make([]byte, 39)},
		{"ipv6 payloadLen mismatch", func() []byte {
			p := probePacketV6(net.ParseIP("fd00::1"), net.ParseIP("fd00::2"), []byte("x"))
			binary.BigEndian.PutUint16(p[4:6], uint16(len(p)-40+1))
			return p
		}()},
		{"oversize", func() []byte {
			big := make([]byte, MaxMessageSize+1)
			big[0] = 4<<4 | 5
			binary.BigEndian.PutUint16(big[2:4], uint16(len(big)))
			copy(big[12:16], net.IPv4(1, 0, 0, 1).To4())
			copy(big[16:20], net.IPv4(1, 0, 0, 2).To4())
			return big
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := dev.SendInnerPacket(tc.pkt); !errors.Is(err, ErrInnerPacketInvalid) {
				t.Fatalf("expected ErrInnerPacketInvalid, got %v", err)
			}
		})
	}
}

func TestSendInnerPacketNoPeer(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev := pair[0].dev
	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 99), []byte("x"))
	if err := dev.SendInnerPacket(pkt); !errors.Is(err, ErrInnerPacketNoPeer) {
		t.Fatalf("expected ErrInnerPacketNoPeer, got %v", err)
	}
}

func TestSendInnerPacketNoSession(t *testing.T) {
	goroutineLeakCheck(t)
	pair := genTestPair(t, false) // 不握手
	dev := pair[0].dev
	peer := probePeerOf(t, dev)

	peer.handshake.mutex.Lock()
	before := peer.handshake.lastSentHandshake
	peer.handshake.mutex.Unlock()
	stagedBefore := len(peer.queue.staged)

	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("x"))
	if err := dev.SendInnerPacket(pkt); !errors.Is(err, ErrInnerPacketNoSession) {
		t.Fatalf("expected ErrInnerPacketNoSession, got %v", err)
	}

	peer.handshake.mutex.Lock()
	after := peer.handshake.lastSentHandshake
	peer.handshake.mutex.Unlock()
	if !after.Equal(before) {
		t.Fatalf("no-session SendInnerPacket triggered handshake: %v -> %v", before, after)
	}
	if len(peer.queue.staged) != stagedBefore {
		t.Fatalf("staged changed: %d -> %d", stagedBefore, len(peer.queue.staged))
	}
	// 对端不应收到任何包。
	select {
	case pkt := <-pair[1].tun.Inbound:
		t.Fatalf("unexpected packet on peer: %d bytes", len(pkt))
	case <-time.After(100 * time.Millisecond):
	}
}

// ── SendInnerPacket：成功发送 / 不丢用户包 / keypair 过期窗口 ─────────────────

func TestSendInnerPacketSuccess(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev := pair[0].dev

	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("mynavpn-probe"))
	if err := dev.SendInnerPacket(pkt); err != nil {
		t.Fatalf("SendInnerPacket: %v", err)
	}
	select {
	case got := <-pair[1].tun.Inbound:
		if string(got) != string(pkt) {
			t.Fatalf("packet mismatch: got %d bytes, want %d bytes", len(got), len(pkt))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for packet on peer TUN")
	}
	// 等待探针发送 goroutine 退出。
	waitFor(t, 5*time.Second, func() bool {
		dev.probeSend.mu.Lock()
		defer dev.probeSend.mu.Unlock()
		return len(dev.probeSend.peers) == 0
	}, "probe send goroutine exit")
}

func TestSendInnerPacketIPv6Route(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev, dev1 := pair[0].dev, pair[1].dev

	// 给两端 peer 追加 IPv6 allowed_ip。
	dev.peers.RLock()
	var peerPK NoisePublicKey
	for k := range dev.peers.keyMap {
		peerPK = k
	}
	dev.peers.RUnlock()
	if err := dev.IpcSet(uapiCfg(
		"public_key", hex.EncodeToString(peerPK[:]),
		"allowed_ip", "fd00::2/128",
	)); err != nil {
		t.Fatal(err)
	}
	dev1.peers.RLock()
	var peerPK1 NoisePublicKey
	for k := range dev1.peers.keyMap {
		peerPK1 = k
	}
	dev1.peers.RUnlock()
	if err := dev1.IpcSet(uapiCfg(
		"public_key", hex.EncodeToString(peerPK1[:]),
		"allowed_ip", "fd00::1/128",
	)); err != nil {
		t.Fatal(err)
	}

	pkt := probePacketV6(net.ParseIP("fd00::1"), net.ParseIP("fd00::2"), []byte("mynavpn-probe"))
	if err := dev.SendInnerPacket(pkt); err != nil {
		t.Fatalf("SendInnerPacket(v6): %v", err)
	}
	select {
	case got := <-pair[1].tun.Inbound:
		if string(got) != string(pkt) {
			t.Fatalf("v6 packet mismatch: got %d bytes, want %d bytes", len(got), len(pkt))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for v6 packet on peer TUN")
	}
	waitFor(t, 5*time.Second, func() bool {
		dev.probeSend.mu.Lock()
		defer dev.probeSend.mu.Unlock()
		return len(dev.probeSend.peers) == 0
	}, "probe send goroutine exit")
}

func TestSendInnerPacketStageFullNoUserDrop(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev := pair[0].dev
	peer := probePeerOf(t, dev)

	// 填满 staged（使用真实池资源，便于清理时归还）。
	type stagedEntry struct {
		elem *QueueOutboundElement
		cont *QueueOutboundElementsContainer
	}
	var filled []stagedEntry
	for i := 0; i < cap(peer.queue.staged); i++ {
		elem := dev.NewOutboundElement()
		cont := dev.GetOutboundElementsContainer()
		cont.elems = append(cont.elems, elem)
		peer.queue.staged <- cont
		filled = append(filled, stagedEntry{elem, cont})
	}
	// 记录池计数（若平台启用上限）。
	countBefore := waitPoolCount(dev.pool.outboundElements)

	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("x"))
	if err := dev.SendInnerPacket(pkt); !errors.Is(err, ErrInnerPacketBusy) {
		t.Fatalf("expected ErrInnerPacketBusy, got %v", err)
	}
	if len(peer.queue.staged) != len(filled) {
		t.Fatalf("staged length changed: %d -> %d", len(filled), len(peer.queue.staged))
	}
	// 确认旧的 staged 容器未被丢弃（逐指针比对）。
	for i, e := range filled {
		got := <-peer.queue.staged
		if got != e.cont {
			t.Fatalf("staged[%d] replaced/dropped: got %p want %p", i, got, e.cont)
		}
	}
	// 放回以便清理（Close 会归还）。
	for _, e := range filled {
		peer.queue.staged <- e.cont
	}
	if dev.pool.outboundElements.max != 0 {
		if got := waitPoolCount(dev.pool.outboundElements); got != countBefore {
			t.Fatalf("pool count leaked: %d -> %d", countBefore, got)
		}
	}
}

func TestSendInnerPacketKeypairExpiryWindow(t *testing.T) {
	goroutineLeakCheck(t)
	dev, peer := newManualDevice(t, &fakeBindSized{1})
	setManualKeypair(t, peer, time.Now().Add(-2*time.Hour)) // 过期 keypair
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}

	peer.handshake.mutex.Lock()
	before := peer.handshake.lastSentHandshake
	peer.handshake.mutex.Unlock()

	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("x"))
	if err := dev.SendInnerPacket(pkt); err != nil {
		t.Fatalf("SendInnerPacket: %v", err)
	}
	// SendStagedPackets 会因 keypair 过期触发握手并保留 staged 探针。
	waitFor(t, 5*time.Second, func() bool {
		peer.handshake.mutex.Lock()
		defer peer.handshake.mutex.Unlock()
		return !peer.handshake.lastSentHandshake.Equal(before)
	}, "handshake initiation triggered")
	if len(peer.queue.staged) != 1 {
		t.Fatalf("staged probe should be retained, got %d", len(peer.queue.staged))
	}
	// 换新鲜 keypair 后再触发，staged 被消费（无 endpoint 时发送失败但资源归还）。
	setManualKeypair(t, peer, time.Now())
	peer.SendStagedPackets()
	if len(peer.queue.staged) != 0 {
		t.Fatalf("staged not consumed after fresh keypair: %d", len(peer.queue.staged))
	}
}

// ── 入站 hook ────────────────────────────────────────────────────────────────

func TestHookConsumeAndPassthrough(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev0, dev1 := pair[0].dev, pair[1].dev

	var got atomic.Int32
	var hookPkt []byte
	var mu sync.Mutex
	dev1.SetInnerPacketHook(func(pkt []byte) bool {
		mu.Lock()
		hookPkt = append([]byte(nil), pkt...)
		mu.Unlock()
		got.Add(1)
		return true
	})

	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("hook-consume"))
	if err := dev0.SendInnerPacket(pkt); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return got.Load() == 1 }, "hook called")
	mu.Lock()
	if string(hookPkt) != string(pkt) {
		mu.Unlock()
		t.Fatal("hook packet mismatch")
	}
	mu.Unlock()
	select {
	case got := <-pair[1].tun.Inbound:
		t.Fatalf("consumed packet leaked to TUN: %d bytes", len(got))
	case <-time.After(100 * time.Millisecond):
	}

	// hook 返回 false：透传写 TUN。
	dev1.SetInnerPacketHook(func(pkt []byte) bool { return false })
	pkt2 := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("hook-pass"))
	if err := dev0.SendInnerPacket(pkt2); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-pair[1].tun.Inbound:
		if string(got) != string(pkt2) {
			t.Fatalf("passthrough mismatch: %d vs %d bytes", len(got), len(pkt2))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for passthrough packet")
	}
}

func TestHookPanicRecover(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev0, dev1 := pair[0].dev, pair[1].dev

	dev1.SetInnerPacketHook(func(pkt []byte) bool {
		panic("hook boom")
	})
	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("hook-panic"))
	if err := dev0.SendInnerPacket(pkt); err != nil {
		t.Fatal(err)
	}
	// panic 视为不消费 → 透传写 TUN。
	select {
	case got := <-pair[1].tun.Inbound:
		if string(got) != string(pkt) {
			t.Fatalf("packet mismatch after hook panic: %d vs %d bytes", len(got), len(pkt))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for passthrough after hook panic")
	}
}

func TestHookTimersStats(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev0, dev1 := pair[0].dev, pair[1].dev
	peer1 := probePeerOf(t, dev1)

	dev1.SetInnerPacketHook(func(pkt []byte) bool { return true })
	rxBefore := peer1.rxBytes.Load()
	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("hook-stats"))
	if err := dev0.SendInnerPacket(pkt); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		return peer1.rxBytes.Load() > rxBefore
	}, "rxBytes updated for consumed packet")
	// 数据接收定时器照常更新（timersActive 时 sendKeepalive pending）。
	waitFor(t, 5*time.Second, func() bool {
		return peer1.timers.sendKeepalive.IsPending()
	}, "timersDataReceived updated for consumed packet")
}

func TestHookConcurrentSetAndCall(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev0, dev1 := pair[0].dev, pair[1].dev

	var consumed atomic.Int32
	dev1.SetInnerPacketHook(func(pkt []byte) bool {
		consumed.Add(1)
		return true
	})

	// 并发切换 hook 与发包，-race 验证 atomic 读写安全。
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		i := 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				dev1.SetInnerPacketHook(func(pkt []byte) bool { return true })
			} else {
				dev1.SetInnerPacketHook(nil)
			}
			i++
		}
	}()
	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("hook-race"))
	for i := 0; i < 20; i++ {
		if err := dev0.SendInnerPacket(pkt); err != nil {
			close(stop)
			wg.Wait()
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestHookAfterSourceValidation(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev0, dev1 := pair[0].dev, pair[1].dev

	var called atomic.Int32
	dev1.SetInnerPacketHook(func(pkt []byte) bool {
		called.Add(1)
		return true
	})

	// 源地址不在 dev1 allowedips（1.0.0.1/32）内 → 源校验失败，hook 不应调用。
	bad := probePacketV4(net.IPv4(1, 0, 0, 99), net.IPv4(1, 0, 0, 2), []byte("bad-src"))
	if err := dev0.SendInnerPacket(bad); err != nil {
		t.Fatal(err)
	}
	// 再发一个合法包确认链路工作（hook 被调用）。
	good := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("good-src"))
	if err := dev0.SendInnerPacket(good); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return called.Load() == 1 }, "hook called once for valid source")
	time.Sleep(100 * time.Millisecond)
	if got := called.Load(); got != 1 {
		t.Fatalf("hook called %d times, want 1 (bad source should be filtered before hook)", got)
	}
}

func TestHookCloseDuringAndAfter(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev0, dev1 := pair[0].dev, pair[1].dev

	var called atomic.Int32
	dev1.SetInnerPacketHook(func(pkt []byte) bool {
		called.Add(1)
		return false
	})
	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("close-hook"))
	if err := dev0.SendInnerPacket(pkt); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return called.Load() == 1 }, "hook called before Close")

	dev1.Close()
	// Close 后发包：dev1 接收 routine 已退出，hook 不再调用。
	for i := 0; i < 5; i++ {
		_ = dev0.SendInnerPacket(pkt)
	}
	time.Sleep(100 * time.Millisecond)
	if got := called.Load(); got != 1 {
		t.Fatalf("hook called %d times after Close, want 1", got)
	}
	// Close 后 SetInnerPacketHook 安全。
	dev1.SetInnerPacketHook(nil)
}

// ── probeSend 生命周期 / 多 peer 去重 ───────────────────────────────────────

func TestSendInnerPacketFullQueuesClose(t *testing.T) {
	goroutineLeakCheck(t)
	bind := newBlockingBind()
	dev, peer := newManualDevice(t, bind)

	// 缩小 outbound 队列容量，便于构造“满队列 + Close”场景（在 peer.Start 前替换）。
	peer.queue.outbound = &autodrainingOutboundQueue{
		c: make(chan *QueueOutboundElementsContainer, 1),
	}
	setManualKeypair(t, peer, time.Now())
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}

	// 填满 outbound：先放 1 个容器让 sender 取走后阻塞在 bind.Send，再放 1 个容器占满队列。
	makeDummy := func() *QueueOutboundElementsContainer {
		elem := dev.NewOutboundElement()
		elem.packet = nil // 模拟加密失败元素：sender 仍会调用 SendBuffers
		cont := dev.GetOutboundElementsContainer()
		cont.elems = append(cont.elems, elem)
		return cont
	}
	peer.queue.outbound.c <- makeDummy()
	waitFor(t, 5*time.Second, func() bool { return bind.sends.Load() == 1 }, "sender blocked in Send")
	peer.queue.outbound.c <- makeDummy()
	waitFor(t, 5*time.Second, func() bool { return len(peer.queue.outbound.c) == 1 }, "outbound queue full")

	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("full-queue"))
	if err := dev.SendInnerPacket(pkt); err != nil {
		t.Fatalf("SendInnerPacket: %v", err)
	}
	// 等待 probeSend goroutine 阻塞在满 outbound 队列上。
	waitFor(t, 5*time.Second, func() bool {
		return dev.probeSend.active.Load() == 1 && len(peer.queue.outbound.c) == 1
	}, "probe send goroutine blocked on full outbound queue")

	closeDone := make(chan struct{})
	go func() {
		dev.Close()
		close(closeDone)
	}()

	// 释放 bind.Send 背压，Close 必须有界完成。
	close(bind.release)
	select {
	case <-closeDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not finish within timeout")
	}
	if active := dev.probeSend.active.Load(); active != 0 {
		t.Fatalf("probeSend active=%d after Close", active)
	}
	// wg 已归零（Wait 立即返回）。
	waitDone := make(chan struct{})
	go func() {
		dev.probeSend.wg.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(time.Second):
		t.Fatal("probeSend.wg not zero after Close")
	}
	// 队列清空（Close 收尾 flush 归还残留）。
	if n := len(peer.queue.outbound.c); n != 0 {
		t.Fatalf("outbound queue not empty after Close: %d", n)
	}
	if n := len(peer.queue.staged); n != 0 {
		t.Fatalf("staged queue not empty after Close: %d", n)
	}
	if dev.pool.outboundElements.max != 0 {
		for name, p := range map[string]*WaitPool{
			"outboundElements":          dev.pool.outboundElements,
			"messageBuffers":            dev.pool.messageBuffers,
			"outboundElementsContainer": dev.pool.outboundElementsContainer,
		} {
			if c := waitPoolCount(p); c != 0 {
				t.Fatalf("pool %s leaked: count=%d", name, c)
			}
		}
	}
}

func TestSendInnerPacketTriggerDedup(t *testing.T) {
	goroutineLeakCheck(t)
	t.Run("same-peer-again", func(t *testing.T) {
		bind := newBlockingBind()
		dev, peer := newManualDevice(t, bind)
		peer.queue.outbound = &autodrainingOutboundQueue{
			c: make(chan *QueueOutboundElementsContainer, 1),
		}
		setManualKeypair(t, peer, time.Now())
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
		// 让 sender 阻塞并占满 outbound 队列，使 probeSend goroutine 停在发送处。
		elem := dev.NewOutboundElement()
		elem.packet = nil
		cont := dev.GetOutboundElementsContainer()
		cont.elems = append(cont.elems, elem)
		peer.queue.outbound.c <- cont
		waitFor(t, 5*time.Second, func() bool { return bind.sends.Load() == 1 }, "sender blocked")
		elem2 := dev.NewOutboundElement()
		elem2.packet = nil
		cont2 := dev.GetOutboundElementsContainer()
		cont2.elems = append(cont2.elems, elem2)
		peer.queue.outbound.c <- cont2

		pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("dedup"))
		for i := 0; i < 4; i++ {
			if err := dev.SendInnerPacket(pkt); err != nil {
				t.Fatalf("SendInnerPacket %d: %v", i, err)
			}
		}
		// 同一 peer 最多 1 个 goroutine，且 again 已置位。
		dev.probeSend.mu.Lock()
		st := dev.probeSend.peers[peer]
		running := st != nil && st.running
		dev.probeSend.mu.Unlock()
		if !running {
			t.Fatal("expected single running probeSend goroutine for peer")
		}
		// 释放背压，所有 staged 探针最终被消费。
		close(bind.release)
		waitFor(t, 5*time.Second, func() bool {
			return len(peer.queue.staged) == 0
		}, "all staged probes consumed")
		dev.Close()
	})

	t.Run("multi-peer", func(t *testing.T) {
		bind := newBlockingBind()
		dev, peerA := newManualDevice(t, bind)
		// 追加 peer B（allowed_ip 1.0.0.3/32）。
		skB, err := newPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		pkB := skB.publicKey()
		if err := dev.IpcSet(uapiCfg(
			"public_key", hex.EncodeToString(pkB[:]),
			"replace_allowed_ips", "true",
			"allowed_ip", "1.0.0.3/32",
		)); err != nil {
			t.Fatal(err)
		}
		peerB := dev.LookupPeer(pkB)
		if peerB == nil {
			t.Fatal("peer B not created")
		}
		peerA.queue.outbound = &autodrainingOutboundQueue{
			c: make(chan *QueueOutboundElementsContainer, 1),
		}
		setManualKeypair(t, peerA, time.Now())
		setManualKeypair(t, peerB, time.Now())
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}

		// 阻塞 A 的发送路径：sender 卡在 bind.Send + outbound 队列满。
		elem := dev.NewOutboundElement()
		elem.packet = nil
		cont := dev.GetOutboundElementsContainer()
		cont.elems = append(cont.elems, elem)
		peerA.queue.outbound.c <- cont
		waitFor(t, 5*time.Second, func() bool { return bind.sends.Load() == 1 }, "sender A blocked")
		elem2 := dev.NewOutboundElement()
		elem2.packet = nil
		cont2 := dev.GetOutboundElementsContainer()
		cont2.elems = append(cont2.elems, elem2)
		peerA.queue.outbound.c <- cont2

		// trigger A（阻塞）。
		pktA := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("peerA"))
		if err := dev.SendInnerPacket(pktA); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 5*time.Second, func() bool {
			dev.probeSend.mu.Lock()
			defer dev.probeSend.mu.Unlock()
			st := dev.probeSend.peers[peerA]
			return st != nil && st.running
		}, "peerA probeSend running")

		// A 在跑时 trigger B：B 必须有独立 goroutine，不丢唤醒。
		pktB := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 3), []byte("peerB"))
		if err := dev.SendInnerPacket(pktB); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 5*time.Second, func() bool {
			return len(peerB.queue.staged) == 0
		}, "peerB staged consumed while peerA blocked")

		close(bind.release)
		dev.Close()
	})
}

func TestSendInnerPacketTriggerPanicRecovery(t *testing.T) {
	goroutineLeakCheck(t)
	// 最小 device/peer（无 sender/其他 goroutine，避免测试自身造成竞态）：
	// 首次 trigger 因 outbound 为 nil 在 SendStagedPackets 内 panic，recover 应复位
	// running/again 并删除 map 条目；修复后再次 trigger 可正常消费 staged。
	dev := &Device{}
	dev.log = NewLogger(LogLevelError, "")
	dev.state.state.Store(uint32(deviceStateUp))
	dev.queue.encryption = &outboundQueue{c: make(chan *QueueOutboundElementsContainer, 1)}

	peer := &Peer{device: dev}
	peer.isRunning.Store(true)
	peer.queue.staged = make(chan *QueueOutboundElementsContainer, 2)
	setManualKeypair(t, peer, time.Now())

	newContainer := func() *QueueOutboundElementsContainer {
		cont := &QueueOutboundElementsContainer{}
		cont.elems = append(cont.elems, &QueueOutboundElement{})
		return cont
	}
	peer.queue.staged <- newContainer()

	dev.triggerProbeSend(peer)
	waitFor(t, 5*time.Second, func() bool {
		dev.probeSend.mu.Lock()
		defer dev.probeSend.mu.Unlock()
		return dev.probeSend.peers[peer] == nil && dev.probeSend.active.Load() == 0
	}, "panic recovery cleanup")

	peer.queue.outbound = &autodrainingOutboundQueue{
		c: make(chan *QueueOutboundElementsContainer, 1),
	}
	peer.queue.staged <- newContainer()
	dev.triggerProbeSend(peer)
	waitFor(t, 5*time.Second, func() bool {
		return len(peer.queue.staged) == 0
	}, "staged consumed after recovery")
	waitFor(t, 5*time.Second, func() bool {
		return dev.probeSend.active.Load() == 0
	}, "trigger goroutine exit after recovery")
}

func TestSendInnerPacketStopPeerRace(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev := pair[0].dev
	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("stop-race"))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				err := dev.SendInnerPacket(pkt)
				switch {
				case err == nil:
				case errors.Is(err, ErrInnerPacketClosed),
					errors.Is(err, ErrInnerPacketDown),
					errors.Is(err, ErrInnerPacketNoPeer),
					errors.Is(err, ErrInnerPacketNoSession),
					errors.Is(err, ErrInnerPacketBusy):
				default:
					t.Errorf("unexpected error: %v", err)
					return
				}
			}
		}()
	}
	peer := probePeerOf(t, dev)
	peer.Stop()
	if err := dev.Up(); err != nil {
		t.Errorf("Up: %v", err)
	}
	close(stop)
	wg.Wait()
}

func TestSendInnerPacketCloseRace(t *testing.T) {
	goroutineLeakCheck(t)
	pair := newProbePair(t)
	dev := pair[0].dev
	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("close-race"))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				err := dev.SendInnerPacket(pkt)
				switch {
				case err == nil:
				case errors.Is(err, ErrInnerPacketClosed),
					errors.Is(err, ErrInnerPacketDown),
					errors.Is(err, ErrInnerPacketNoPeer),
					errors.Is(err, ErrInnerPacketNoSession),
					errors.Is(err, ErrInnerPacketBusy):
				default:
					t.Errorf("unexpected error: %v", err)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			dev.SetInnerPacketHook(func(pkt []byte) bool { return false })
			dev.SetInnerPacketHook(nil)
		}
	}()
	dev.Close()
	close(stop)
	wg.Wait()
}

// ── 基准 ─────────────────────────────────────────────────────────────────────

func BenchmarkCallInnerHook(b *testing.B) {
	pkt := make([]byte, 92)
	box := &innerPacketHookBox{hook: func(p []byte) bool { return false }}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if callInnerHook(box, pkt) {
			b.Fatal("unexpected consume")
		}
	}
}

func BenchmarkInnerHookNilLoad(b *testing.B) {
	var dev Device
	pkt := make([]byte, 92)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if box := dev.innerHook.Load(); box != nil {
			if callInnerHook(box, pkt) {
				b.Fatal("unexpected consume")
			}
		}
	}
}

func BenchmarkSendInnerPacket(b *testing.B) {
	pair := genTestPair(b, false)
	pair.Send(b, Ping, nil)
	dev := pair[0].dev
	pkt := probePacketV4(net.IPv4(1, 0, 0, 1), net.IPv4(1, 0, 0, 2), []byte("bench"))
	// 持续读取对端 TUN，避免接收侧阻塞。
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-pair[1].tun.Inbound:
			}
		}
	}()
	defer close(stop)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := dev.SendInnerPacket(pkt); err != nil {
			b.Fatalf("SendInnerPacket: %v", err)
		}
	}
	b.StopTimer()
	waitFor(b, 5*time.Second, func() bool {
		dev.probeSend.mu.Lock()
		defer dev.probeSend.mu.Unlock()
		return len(dev.probeSend.peers) == 0
	}, "probe send goroutine exit")
}
