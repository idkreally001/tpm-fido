package fidohid

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"sync"
	"time"

	"github.com/psanford/tpm-fido/fidoauth"
	"github.com/psanford/uhid"
)

func New(ctx context.Context, name string) (*SoftToken, error) {
	d, err := uhid.NewDevice(name, rdesc)
	if err != nil {
		return nil, err
	}

	d.Data.Bus = busUSB
	d.Data.VendorID = vendorID
	d.Data.ProductID = productID

	evtChan, err := d.Open(ctx)
	if err != nil {
		return nil, err
	}

	t := SoftToken{
		device:    d,
		evtChan:   evtChan,
		authEvent: make(chan AuthEvent),
		cancelFns: make(map[uint32]context.CancelFunc),
	}

	return &t, nil
}

type SoftToken struct {
	device    *uhid.Device
	evtChan   chan uhid.Event
	authEvent chan AuthEvent

	authFunc func()

	// cancelFns holds the cancel func for each channel's in-flight
	// request, if any, so an incoming CTAPHID_CANCEL packet can abort it.
	// Guarded by cancelMu since it's written by Run's packet-reading
	// goroutine and read/deleted from request-handling goroutines.
	cancelMu  sync.Mutex
	cancelFns map[uint32]context.CancelFunc

	writeMu sync.Mutex
}

type AuthEvent struct {
	chanID uint32
	cmd    CmdType

	Req   *fidoauth.AuthenticatorRequest
	Cbor  []byte
	Error error

	// Ctx is canceled if the platform sends CTAPHID_CANCEL for this
	// request's channel while it's still being handled. Handlers that can
	// block for a long time (waiting on user presence/PIN entry) should
	// select on Ctx.Done() and abort the operation without writing a
	// response, matching real authenticator behavior for a canceled
	// request.
	Ctx context.Context
}

func (e AuthEvent) IsCbor() bool {
	return e.cmd == CmdCbor
}

func (t *SoftToken) Events() chan AuthEvent {
	return t.authEvent
}

func (t *SoftToken) Run(ctx context.Context) {
	channels := make(map[uint32]bool)
	allocateChan := func() (uint32, bool) {
		for k := uint32(1); k < (1<<32)-1; k++ {
			inUse := channels[k]
			if !inUse {
				channels[k] = true
				return k, true
			}
		}
		return 0, false
	}

	pktChan := make(chan Packet)
	go parsePackets(ctx, t.evtChan, pktChan)

	for {
		var (
			innerMsg  []byte
			needSize  uint16
			reqChanID uint32
			cmd       CmdType
		)

		for pkt := range pktChan {
			if pkt.IsInitial {
				if len(innerMsg) > 0 {
					log.Print("new initial packet while pending packets still exist")
					innerMsg = make([]byte, 0)
					needSize = 0
				}
				needSize = pkt.TotalSize
				reqChanID = pkt.ChannelID
				cmd = pkt.Command
			}
			innerMsg = append(innerMsg, pkt.Data...)
			if len(innerMsg) >= int(needSize) {
				break
			}
		}

		innerMsg = innerMsg[:int(needSize)]

		switch cmd {
		case CmdInit:
			chanID, ok := allocateChan()
			if !ok {
				log.Fatalf("Channel id exhaustion")
			}

			var nonce [8]byte
			copy(nonce[:], innerMsg)

			resp := newInitResponse(chanID, nonce)

			err := t.writeFrames(reqChanID, CmdInit, resp.Marshal(), 0)
			if err != nil {
				log.Printf("Write Init resp err: %s", err)
				continue
			}
		case CmdMsg:
			reqCtx := t.registerRequest(reqChanID)
			req, err := fidoauth.DecodeAuthenticatorRequest(innerMsg)

			evt := AuthEvent{
				chanID: reqChanID,
				cmd:    cmd,
				Req:    req,
				Error:  err,
				Ctx:    reqCtx,
			}

			select {
			case t.authEvent <- evt:
			case <-ctx.Done():
				return
			}
		case CmdCbor:
			reqCtx := t.registerRequest(reqChanID)
			evt := AuthEvent{
				chanID: reqChanID,
				cmd:    cmd,
				Cbor:   innerMsg,
				Ctx:    reqCtx,
			}

			select {
			case t.authEvent <- evt:
			case <-ctx.Done():
				return
			}
		case CmdCancel:
			// Per CTAPHID spec, CANCEL takes no response -- it just aborts
			// whatever request is currently in flight on this channel, if
			// any. If nothing is in flight (already completed, or nothing
			// was ever started), this is a no-op.
			t.cancelRequest(reqChanID)
		default:
			log.Printf("unsuppoted cmd: %s %d", cmd, cmd)
			t.writeFrames(reqChanID, cmd, nil, swInsNotSupported)
		}
	}
}

// registerRequest records a cancelable context for chanID's new in-flight
// request, replacing (and canceling) any previous one on the same channel --
// a platform is only ever supposed to have one request outstanding per
// channel, but this keeps a stray leftover from leaking if it does.
func (t *SoftToken) registerRequest(chanID uint32) context.Context {
	ctx, cancel := context.WithCancel(context.Background())

	t.cancelMu.Lock()
	if prev, ok := t.cancelFns[chanID]; ok {
		prev()
	}
	t.cancelFns[chanID] = cancel
	t.cancelMu.Unlock()

	return ctx
}

// cancelRequest aborts chanID's in-flight request, if any.
func (t *SoftToken) cancelRequest(chanID uint32) {
	t.cancelMu.Lock()
	cancel, ok := t.cancelFns[chanID]
	delete(t.cancelFns, chanID)
	t.cancelMu.Unlock()

	if ok {
		cancel()
	}
}

// clearRequest marks chanID's in-flight request as complete, without
// canceling it -- called once a handler has finished (successfully or not)
// so a later CANCEL for an already-finished request is a harmless no-op
// rather than canceling some unrelated later request that reused the slot.
func (t *SoftToken) clearRequest(chanID uint32) {
	t.cancelMu.Lock()
	delete(t.cancelFns, chanID)
	t.cancelMu.Unlock()
}

const (
	busUSB = 0x03

	vendorID  = 0x15d9
	productID = 0x0a37

	frameTypeInit = 0x80
	frameTypeCont = 0x00

	CmdPing      CmdType = 0x01 // Echo data through local processor only
	CmdMsg       CmdType = 0x03 // Send U2F message frame
	CmdLock      CmdType = 0x04 // Send lock channel command
	CmdInit      CmdType = 0x06 // Channel initialization
	CmdWink      CmdType = 0x08 // Send device identification wink
	CmdCbor      CmdType = 0x10 // Send encapsulated CTAP CBOR
	CmdCancel    CmdType = 0x11 // Cancel any outstanding request on this channel
	CmdKeepAlive CmdType = 0x3b // Sent while a request is still being processed
	CmdSync      CmdType = 0x3c // Protocol resync command
	CmdError     CmdType = 0x3f // Error response

	vendorSpecificFirstCmd = 0x40
	vendorSpecificLastCmd  = 0x7f

	reportLen            = 64
	initialPacketDataLen = reportLen - 7
	contPacketDataLen    = reportLen - 5

	u2fProtocolVersion = 2
	deviceMajor        = 1
	deviceMinor        = 0
	deviceBuild        = 0
	winkCapability     = 0x01
	lockCapability     = 0x02
	cborCapability     = 0x04
	nmsgCapability     = 0x08

	swInsNotSupported = 0x6D00 // The Instruction of the request is not supported
)

type CmdType uint8

func (c CmdType) IsVendorSpecific() bool {
	return c >= vendorSpecificFirstCmd && c <= vendorSpecificLastCmd
}

func (c CmdType) String() string {
	switch c {
	case CmdPing:
		return "CmdPing"
	case CmdMsg:
		return "CmdMsg"
	case CmdLock:
		return "CmdLock"
	case CmdInit:
		return "CmdInit"
	case CmdWink:
		return "CmdWink"
	case CmdSync:
		return "CmdSync"
	case CmdError:
		return "CmdError"
	case CmdCbor:
		return "CmdCbor"
	}

	if c >= vendorSpecificFirstCmd && c <= vendorSpecificLastCmd {
		return fmt.Sprintf("CmdVendor<%d>", c)
	}
	return fmt.Sprintf("CmdUnknown<%d>", c)
}

// src: http://www.usb.org/developers/hidpage/HUTRR48.pdf
var rdesc = []byte{
	0x06, 0xd0, 0xf1, //	USAGE_PAGE (FIDO Alliance)
	0x09, 0x01, //				USAGE (U2F HID Authenticator Device)
	0xa1, 0x01, //				COLLECTION (Application)
	0x09, 0x20, //					USAGE (Input Report Data)
	0x15, 0x00, //					LOGICAL_MINIMUM (0)
	0x26, 0xff, 0x00, //		LOGICAL_MAXIMUM (255)
	0x75, 0x08, //					REPORT_SIZE (8)
	0x95, 0x40, //					REPORT_COUNT (64)
	0x81, 0x02, //					INPUT (Data,Var,Abs)
	0x09, 0x21, //					USAGE (Output Report Data)
	0x15, 0x00, //					LOGICAL_MINIMUM (0)
	0x26, 0xff, 0x00, //		LOGICAL_MAXIMUM (255)
	0x75, 0x08, //					REPORT_SIZE (8)
	0x95, 0x40, //					REPORT_COUNT (64)
	0x91, 0x02, //					OUTPUT (Data,Var,Abs)
	0xc0, //							END_COLLECTION
}

func parsePackets(ctx context.Context, evtChan chan uhid.Event, pktChan chan Packet) {
	for {
		var (
			evt uhid.Event
			ok  bool
		)

		select {
		case evt, ok = <-evtChan:
			if !ok {
				return
			}
		case <-ctx.Done():
			return
		}

		if evt.Err != nil {
			log.Fatalf("got evt err: %s", evt.Err)
		}

		// Output means the kernel has sent us data
		if evt.Type == uhid.Output {

			r := newPacketReader(bytes.NewReader(evt.Data))
			b1 := make([]byte, 1)
			r.ReadFull(b1) // ignore first byte

			var channelID uint32
			r.Read(binary.BigEndian, &channelID)

			_, err := r.ReadFull(b1)
			if err != nil {
				log.Printf("U2F protocol read error")
				continue
			}
			typeOrSeqNo := b1[0]

			if typeOrSeqNo&frameTypeInit == frameTypeInit {
				typ := typeOrSeqNo
				cmd := typ ^ frameTypeInit

				var totalSize uint16
				r.Read(binary.BigEndian, &totalSize)

				data := make([]byte, initialPacketDataLen)
				_, err := r.ReadFull(data)
				if err != nil {
					log.Printf("U2F protocol read error")
					continue
				}

				p := Packet{
					ChannelID: channelID,
					IsInitial: true,
					Command:   CmdType(cmd),
					TotalSize: totalSize,
					Data:      data,
				}

				select {
				case pktChan <- p:
				case <-ctx.Done():
					return
				}
			} else {
				seqNo := typeOrSeqNo

				data := make([]byte, contPacketDataLen)
				_, err := r.ReadFull(data)
				if err != nil {
					log.Printf("U2F protocol read error")
					continue
				}

				p := Packet{
					ChannelID: channelID,
					SeqNo:     seqNo,
					Data:      data,
				}

				select {
				case pktChan <- p:
				case <-ctx.Done():
					return
				}
			}
		}
	}
}

type Packet struct {
	ChannelID uint32
	IsInitial bool
	Command   CmdType
	SeqNo     byte
	TotalSize uint16
	Data      []byte
}

func newPacketReader(r io.Reader) *packetReader {
	return &packetReader{
		r: r,
	}
}

type packetReader struct {
	r   io.Reader
	err error
}

func (r *packetReader) Error() error {
	return r.err
}

func (pr *packetReader) Read(order binary.ByteOrder, data interface{}) error {
	if pr.err != nil {
		return pr.err
	}

	err := binary.Read(pr.r, order, data)
	if err != nil {
		pr.err = err
	}
	return err
}

func (pr *packetReader) ReadFull(b []byte) (int, error) {
	if pr.err != nil {
		return 0, pr.err
	}

	n, err := io.ReadFull(pr.r, b)
	if err != nil {
		pr.err = err
		return n, err
	}
	return n, nil
}

func mustRand(size int) []byte {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}

	return b
}

type frameInit struct {
	ChannelID       uint32
	Command         uint8
	Data            []byte
	TotalPayloadLen uint16
}

func (fi *frameInit) Marshal() []byte {
	buf := new(bytes.Buffer)
	binary.Write(buf, binary.BigEndian, fi.ChannelID)
	buf.WriteByte(fi.Command)
	binary.Write(buf, binary.BigEndian, fi.TotalPayloadLen)
	buf.Write(fi.Data)
	if len(fi.Data) < initialPacketDataLen {
		pad := make([]byte, initialPacketDataLen-len(fi.Data))
		buf.Write(pad)
	}

	return buf.Bytes()
}

type frameCont struct {
	ChannelID uint32
	SeqNo     uint8
	Data      []byte
}

func (fi *frameCont) Marshal() []byte {
	buf := new(bytes.Buffer)
	binary.Write(buf, binary.BigEndian, fi.ChannelID)
	buf.WriteByte(fi.SeqNo)
	buf.Write(fi.Data)
	if len(fi.Data) < contPacketDataLen {
		pad := make([]byte, contPacketDataLen-len(fi.Data))

		buf.Write(pad)
	}
	return buf.Bytes()
}

type initResponse struct {
	Nonce              [8]byte
	Channel            uint32
	ProtocolVersion    byte
	MajorDeviceVersion byte
	MinorDeviceVersion byte
	BuildDeviceVersion byte
	RawCapabilities    byte
}

func newInitResponse(channelID uint32, nonce [8]byte) *initResponse {
	return &initResponse{
		Nonce:              nonce,
		Channel:            channelID,
		ProtocolVersion:    u2fProtocolVersion,
		MajorDeviceVersion: deviceMajor,
		MinorDeviceVersion: deviceMinor,
		BuildDeviceVersion: deviceBuild,
		RawCapabilities:    cborCapability,
	}
}

func (resp *initResponse) Marshal() []byte {
	buf := new(bytes.Buffer)
	buf.Write(resp.Nonce[:])
	binary.Write(buf, binary.BigEndian, resp.Channel)
	buf.Write([]byte{
		resp.ProtocolVersion,
		resp.MajorDeviceVersion,
		resp.MinorDeviceVersion,
		resp.BuildDeviceVersion,
		resp.RawCapabilities,
	})

	return buf.Bytes()
}

const (
	KeepAliveProcessing byte = 0x01
	KeepAliveUPNeeded   byte = 0x02
)

func (t *SoftToken) writeFrames(chanID uint32, cmd CmdType, data []byte, status uint16) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return writeRespose(t.device, chanID, cmd, data, status)
}

// StartKeepAlive sends CTAPHID_KEEPALIVE (0x3B) packets every 100ms while a
// handler is blocked waiting on user verification or presence, preventing the
// browser's HID inactivity timeout from aborting the transaction.
func (t *SoftToken) StartKeepAlive(ctx context.Context, evt AuthEvent, status byte) func() {
	stopCh := make(chan struct{})
	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(stopCh)
			<-done
		})
	}

	go func() {
		defer close(done)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = t.writeFrames(evt.chanID, CmdKeepAlive, []byte{status}, 0)
			}
		}
	}()

	return stop
}

func (t *SoftToken) WriteResponse(ctx context.Context, evt AuthEvent, data []byte, status uint16) error {
	t.clearRequest(evt.chanID)
	return t.writeFrames(evt.chanID, evt.cmd, data, status)
}

// WriteCborResponse writes a CTAP2 response: a single status byte
// (ctap2Status, 0x00 = success) followed by the raw CBOR body. Unlike
// WriteResponse (U2F), the status is not a trailing 2-byte SW.
func (t *SoftToken) WriteCborResponse(ctx context.Context, evt AuthEvent, cborBody []byte, ctap2Status byte) error {
	t.clearRequest(evt.chanID)
	data := append([]byte{ctap2Status}, cborBody...)
	log.Printf("WriteCborResponse cmd=%s chanID=%d status=0x%02x len=%d", evt.cmd, evt.chanID, ctap2Status, len(data))
	return t.writeFrames(evt.chanID, evt.cmd, data, 0)
}

func writeRespose(d *uhid.Device, chanID uint32, cmd CmdType, data []byte, status uint16) error {

	initial := true
	pktSize := initialPacketDataLen

	if status > 0 {
		statusBytes := make([]byte, 2)
		binary.BigEndian.PutUint16(statusBytes, status)
		data = append(data, statusBytes...)
	}

	totalSize := uint16(len(data))
	var seqNo uint8
	for len(data) > 0 {
		sliceSize := pktSize
		if len(data) < sliceSize {
			sliceSize = len(data)
		}

		pktData := data[:sliceSize]
		data = data[sliceSize:]

		if initial {
			initial = false
			pktSize = contPacketDataLen
			frame := frameInit{
				ChannelID:       chanID,
				Command:         uint8(cmd) | frameTypeInit,
				Data:            pktData,
				TotalPayloadLen: totalSize,
			}

			payload := frame.Marshal()

			resp := uhid.Input2Request{
				RequestType: uhid.Input2,
				DataSize:    uint16(len(payload)),
			}
			copy(resp.Data[:], payload)

			err := d.WriteEvent(resp)
			if err != nil {
				return err
			}
		} else {
			frame := frameCont{
				ChannelID: chanID,
				SeqNo:     seqNo,
				Data:      pktData,
			}

			payload := frame.Marshal()

			resp := uhid.Input2Request{
				RequestType: uhid.Input2,
				DataSize:    uint16(len(payload)),
			}
			copy(resp.Data[:], payload)

			err := d.WriteEvent(resp)
			if err != nil {
				return err
			}
			seqNo++
		}
	}

	return nil
}
