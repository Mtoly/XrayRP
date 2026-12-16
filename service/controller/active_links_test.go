package controller

import (
	"context"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

type recordingReader struct {
	closed      bool
	interrupted bool
}

func (r *recordingReader) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, io.EOF }
func (r *recordingReader) Close() error                              { r.closed = true; return nil }
func (r *recordingReader) Interrupt()                                { r.interrupted = true }

type recordingWriter struct {
	closed bool
}

func (w *recordingWriter) WriteMultiBuffer(buf.MultiBuffer) error { return nil }
func (w *recordingWriter) Close() error                           { w.closed = true; return nil }

func newRecordedLink() (*transport.Link, *recordingReader, *recordingWriter) {
	reader, writer := &recordingReader{}, &recordingWriter{}
	return &transport.Link{Reader: reader, Writer: writer}, reader, writer
}

func TestActiveLinksClosesOnlyRemovedUser(t *testing.T) {
	links := newActiveLinks()
	linkA, readerA, writerA := newRecordedLink()
	linkB, readerB, writerB := newRecordedLink()
	if !links.track("node", "node|1", linkA, nil) || !links.track("node", "node|2", linkB, nil) {
		t.Fatal("fresh node must admit tracked users before the first commit")
	}

	closed := links.apply("node", []string{"node|2"}, []string{"node|1"})
	if closed != 1 {
		t.Fatalf("closed links = %d, want 1", closed)
	}
	if !readerA.interrupted || !writerA.closed {
		t.Fatal("removed user link was not interrupted")
	}
	if readerB.closed || readerB.interrupted || writerB.closed {
		t.Fatal("retained user link must stay untouched")
	}
	if links.track("node", "node|1", linkA, nil) {
		t.Fatal("removed user must not be tracked again after the commit")
	}
}

func TestActiveLinksKeepsRotatedUser(t *testing.T) {
	links := newActiveLinks()
	link, reader, writer := newRecordedLink()
	if !links.track("node", "node|1", link, nil) {
		t.Fatal("fresh node must admit tracked users before the first commit")
	}
	links.apply("node", []string{"node|1", "node|2"}, nil)

	// The panel reports a credential change as Deleted+Added under the same
	// runtime key, so the old key is named as removed while still allowed.
	if closed := links.apply("node", []string{"node|1", "node|2"}, []string{"node|1"}); closed != 0 {
		t.Fatalf("closed links = %d, want 0 for a credential rotation", closed)
	}
	if reader.closed || reader.interrupted || writer.closed {
		t.Fatal("rotated user's live link must stay untouched")
	}
	// The rotated user stays admitted for new links as well.
	fresh, _, _ := newRecordedLink()
	if !links.track("node", "node|1", fresh, nil) {
		t.Fatal("rotated user must stay admitted for new links")
	}
}

func TestActiveLinksUntrackForgetsFinishedLink(t *testing.T) {
	links := newActiveLinks()
	link, reader, writer := newRecordedLink()
	if !links.track("node", "node|1", link, nil) {
		t.Fatal("track rejected a user before the first commit")
	}
	links.untrack("node", "node|1", link)

	if closed := links.apply("node", nil, []string{"node|1"}); closed != 0 {
		t.Fatalf("closed links = %d, want 0", closed)
	}
	if reader.closed || reader.interrupted || writer.closed {
		t.Fatal("finished link must not be closed again")
	}
}

func inboundContext(tag, user string) context.Context {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Tag:    tag,
		User:   &protocol.MemoryUser{Email: user},
		Source: xnet.TCPDestination(xnet.ParseAddress("127.0.0.1"), 1234),
	})
	return ctx
}

func TestDataPathDispatchRejectsUserRemovedBeforeDispatch(t *testing.T) {
	links := newActiveLinks()
	links.apply("node", []string{"node|2"}, []string{"node|1"})
	base := &fakeOutboundHandler{tag: "node"}
	wrapper := &dataPathWrapper{Handler: base, tag: "node", activeLinks: links}
	link, reader, writer := newRecordedLink()

	wrapper.Dispatch(inboundContext("node", "node|1"), link)

	if base.dispatched {
		t.Fatal("removed user must not reach the outbound handler")
	}
	if !reader.interrupted || !writer.closed {
		t.Fatal("rejected link was not interrupted")
	}
}

func TestDataPathDispatchTracksCommittedUserAndUntracksOnReturn(t *testing.T) {
	links := newActiveLinks()
	links.apply("node", []string{"node|1"}, nil)
	base := &fakeOutboundHandler{tag: "node"}
	wrapper := &dataPathWrapper{Handler: base, tag: "node", activeLinks: links}
	link, reader, writer := newRecordedLink()

	wrapper.Dispatch(inboundContext("node", "node|1"), link)
	if !base.dispatched {
		t.Fatal("admitted user did not reach the outbound handler")
	}

	if closed := links.apply("node", nil, []string{"node|1"}); closed != 0 {
		t.Fatalf("closed links = %d, want 0 after dispatch returned", closed)
	}
	if reader.closed || writer.closed {
		t.Fatal("finished link must not be closed after dispatch returned")
	}
}

func TestActiveLinksClearDropsNode(t *testing.T) {
	links := newActiveLinks()
	links.apply("node", []string{"node|1"}, nil)
	links.clear("node")
	if !links.track("node", "node|1", &transport.Link{}, nil) {
		t.Fatal("cleared node must fall back to the limiter-owned rejection")
	}
}
