/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"sync"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var (
	ErrInnerPacketClosed    = errors.New("device: closed")
	ErrInnerPacketDown      = errors.New("device: down")
	ErrInnerPacketInvalid   = errors.New("device: invalid inner packet")
	ErrInnerPacketNoPeer    = errors.New("device: no peer for destination")
	ErrInnerPacketNoSession = errors.New("device: no active session")
	ErrInnerPacketBusy      = errors.New("device: outbound path busy")
)

// InnerPacketHook 在 RoutineSequentialReceiver 中、对已通过解密 + replay +
// 源地址校验的内层 IP 数据包调用（在写 tun 之前）。
//
// 返回 true 表示该包已被消费（不写 tun）；false 表示原样透传写 tun。
//
// 约定：
//   - packet 只在回调期间有效（指向 device 的复用 buffer），回调不得保留 slice；
//     需要留存必须自行拷贝。
//   - 会被多个 peer 的 RoutineSequentialReceiver 并发调用；必须并发安全。
//   - 不得阻塞（在接收热路径上）；失败/异常一律返回 false（fail-open）。
//   - 不得 panic；device 侧仍会 recover 兜底（见 callInnerHook）。
type InnerPacketHook func(packet []byte) bool

type innerPacketHookBox struct {
	hook InnerPacketHook
}

// SetInnerPacketHook 设置/清除入站 hook。传 nil 恢复默认（零行为变化）。
// 线程安全；建议在 device 创建后、Up 前设置，运行期亦可。
func (device *Device) SetInnerPacketHook(hook InnerPacketHook) {
	if hook == nil {
		device.innerHook.Store(nil)
		return
	}
	device.innerHook.Store(&innerPacketHookBox{hook: hook})
}

// callInnerHook 安全调用 hook：panic 视为不消费（fail-open，透传写 tun）。
func callInnerHook(box *innerPacketHookBox, packet []byte) (consumed bool) {
	defer func() {
		if recover() != nil {
			consumed = false
		}
	}()
	return box.hook(packet)
}

// SendInnerPacket 把一个完整的内层 IP 包（IPv4/IPv6，含 IP 头）送入 WG device
// 的既有出站路径：按目的地址查 allowedips → peer → staged → 加密 → bind。
//
// 非阻塞：不经过 tun.Device.Read；不持有 device.state 锁；缓冲池用 TryGet；
// staged 用 TryStagePackets（不丢旧、满则 ErrInnerPacketBusy）；发送搬运由
// 按 peer 去重的短命 goroutine 触发。调用方只在探针场景使用。
func (device *Device) SendInnerPacket(pkt []byte) error {
	if device.isClosed() {
		return ErrInnerPacketClosed
	}
	if !device.isUp() {
		return ErrInnerPacketDown
	}
	if len(pkt) == 0 {
		return ErrInnerPacketInvalid
	}

	var dst []byte
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < ipv4.HeaderLen {
			return ErrInnerPacketInvalid
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < ipv4.HeaderLen || ihl > len(pkt) {
			return ErrInnerPacketInvalid
		}
		totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
		if totalLen != len(pkt) || totalLen < ihl+8 {
			return ErrInnerPacketInvalid
		}
		dst = pkt[IPv4offsetDst : IPv4offsetDst+net.IPv4len]
	case 6:
		if len(pkt) < ipv6.HeaderLen {
			return ErrInnerPacketInvalid
		}
		payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
		if ipv6.HeaderLen+payloadLen != len(pkt) {
			return ErrInnerPacketInvalid
		}
		dst = pkt[IPv6offsetDst : IPv6offsetDst+net.IPv6len]
	default:
		return ErrInnerPacketInvalid
	}

	peer := device.allowedips.Lookup(dst)
	if peer == nil || !peer.isRunning.Load() {
		return ErrInnerPacketNoPeer
	}
	if peer.keypairs.Current() == nil {
		return ErrInnerPacketNoSession
	}

	padding := device.paddings.transport.Load()
	offset := MessageTransportHeaderSize + int(padding)
	if len(pkt) > MaxMessageSize-offset {
		return ErrInnerPacketInvalid
	}

	elemAny, ok := device.pool.outboundElements.TryGet()
	if !ok {
		return ErrInnerPacketBusy
	}
	elem := elemAny.(*QueueOutboundElement)
	bufAny, ok := device.pool.messageBuffers.TryGet()
	if !ok {
		device.PutOutboundElement(elem)
		return ErrInnerPacketBusy
	}
	buf := bufAny.(*[MaxMessageSize]byte)
	contAny, ok := device.pool.outboundElementsContainer.TryGet()
	if !ok {
		device.PutMessageBuffer(buf)
		device.PutOutboundElement(elem)
		return ErrInnerPacketBusy
	}
	container := contAny.(*QueueOutboundElementsContainer)
	container.Mutex = sync.Mutex{}
	container.elems = container.elems[:0]

	elem.buffer = buf
	elem.padding = padding
	elem.nonce = 0
	elem.isKeepalive = false
	elem.peer = nil
	elem.keypair = nil
	copy(elem.buffer[offset:], pkt)
	elem.packet = elem.buffer[offset : offset+len(pkt)]
	container.elems = append(container.elems, elem)

	peer.state.Lock()
	if !peer.isRunning.Load() {
		peer.state.Unlock()
		device.putInnerPacketResources(elem, container)
		return ErrInnerPacketNoPeer
	}
	if !peer.TryStagePackets(container) {
		peer.state.Unlock()
		device.putInnerPacketResources(elem, container)
		return ErrInnerPacketBusy
	}
	peer.state.Unlock()

	device.triggerProbeSend(peer)
	return nil
}

func (device *Device) putInnerPacketResources(elem *QueueOutboundElement, container *QueueOutboundElementsContainer) {
	device.PutMessageBuffer(elem.buffer)
	device.PutOutboundElement(elem)
	device.PutOutboundElementsContainer(container)
}

// TryStagePackets 非阻塞地把 elems 放入 staged 队列；队列满返回 false。
// 不丢弃 staged 中已有的包（与 StagePackets 的丢最旧语义不同）。
//
// 调用方必须持有 peer.state.Lock（与 peer.Start/Stop 同一把锁）。
func (peer *Peer) TryStagePackets(elems *QueueOutboundElementsContainer) bool {
	select {
	case peer.queue.staged <- elems:
		return true
	default:
		return false
	}
}

type probePeerSend struct {
	running bool
	again   bool
}

// triggerProbeSend 调度一个短命 goroutine 调用 peer.SendStagedPackets()。
// 按 *Peer 维度去重：每个 peer 最多 1 个 goroutine；运行中再次触发置 again，
// 保证入队与消费之间的唤醒不丢失；不同 peer 互不阻塞。
func (device *Device) triggerProbeSend(peer *Peer) {
	ps := &device.probeSend
	ps.mu.Lock()
	if ps.closed {
		ps.mu.Unlock()
		return
	}
	if ps.peers == nil {
		ps.peers = make(map[*Peer]*probePeerSend)
	}
	st := ps.peers[peer]
	if st == nil {
		st = &probePeerSend{}
		ps.peers[peer] = st
	}
	if st.running {
		st.again = true
		ps.mu.Unlock()
		return
	}
	st.running = true
	ps.wg.Add(1)
	ps.active.Add(1)
	ps.mu.Unlock()

	go func() {
		defer func() {
			ps.active.Add(-1)
			ps.wg.Done()
		}()
		defer func() {
			if r := recover(); r != nil {
				if device.log != nil {
					device.log.Errorf("probe send trigger panic: %v", r)
				}
				ps.mu.Lock()
				st.running = false
				st.again = false
				delete(ps.peers, peer)
				ps.mu.Unlock()
			}
		}()
		for {
			peer.SendStagedPackets()
			ps.mu.Lock()
			if !st.again {
				st.running = false
				delete(ps.peers, peer)
				ps.mu.Unlock()
				return
			}
			st.again = false
			ps.mu.Unlock()
		}
	}()
}

// closeProbeSend 在 Device.Close 的 downLocked() 之后调用：置 closed 阻止新
// goroutine 启动，并等待所有已启动的探针发送 goroutine 退出。
func (device *Device) closeProbeSend() {
	ps := &device.probeSend
	ps.mu.Lock()
	ps.closed = true
	ps.mu.Unlock()

	// 若某个 goroutine 阻塞在已停止 peer 的满 outbound 队列上（sender 已退出），
	// 反复 flush outbound 队列腾出空间让其继续并退出；同时等待全部退出。
	for ps.active.Load() > 0 {
		device.flushStoppedPeerOutboundQueues()
		runtime.Gosched()
	}
	ps.wg.Wait()
	// 归还退出前最后入队的残留容器（此时所有探针发送 goroutine 已退出）。
	device.flushStoppedPeerOutboundQueues()
}

func (device *Device) flushStoppedPeerOutboundQueues() {
	device.peers.RLock()
	defer device.peers.RUnlock()
	for _, peer := range device.peers.keyMap {
		if peer.queue.outbound != nil {
			device.flushOutboundQueue(peer.queue.outbound)
		}
	}
}
