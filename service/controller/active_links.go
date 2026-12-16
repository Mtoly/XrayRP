package controller

import (
	"net"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/transport"
)

// activeLinks tracks the data path links currently forwarding traffic for each
// node and user. A committed panel sync publishes the new user set and closes
// the links of users that lost permission, without rebuilding the inbound or
// touching any shared transport.
type activeLink struct {
	link *transport.Link
	conn net.Conn
}

type activeLinks struct {
	mu      sync.Mutex
	allowed map[string]map[string]struct{}
	live    map[string]map[string]map[*activeLink]struct{}
}

func newActiveLinks() *activeLinks {
	return &activeLinks{
		allowed: make(map[string]map[string]struct{}),
		live:    make(map[string]map[string]map[*activeLink]struct{}),
	}
}

// track registers one forwarding link and reports whether the user is still in
// the last committed list. A node without a committed list lets the link pass:
// until the first successful sync the limiter owns rejection.
func (l *activeLinks) track(tag, user string, link *transport.Link, conn net.Conn) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if allowed, committed := l.allowed[tag]; committed {
		if _, ok := allowed[user]; !ok {
			return false
		}
	}
	users := l.live[tag]
	if users == nil {
		users = make(map[string]map[*activeLink]struct{})
		l.live[tag] = users
	}
	links := users[user]
	if links == nil {
		links = make(map[*activeLink]struct{})
		users[user] = links
	}
	links[&activeLink{link: link, conn: conn}] = struct{}{}
	return true
}

// untrack drops a finished link so idle connections never stay in the table.
func (l *activeLinks) untrack(tag, user string, link *transport.Link) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	users := l.live[tag]
	if users == nil {
		return
	}
	links := users[user]
	if links == nil {
		return
	}
	for entry := range links {
		if entry.link == link {
			delete(links, entry)
		}
	}
	if len(links) == 0 {
		delete(users, user)
	}
	if len(users) == 0 {
		delete(l.live, tag)
	}
}

// apply publishes the user set of a committed sync and interrupts every live
// link of the users that are gone from the previous committed set or named as
// removed. Closing happens outside the lock.
func (l *activeLinks) apply(tag string, allowed, removed []string) int {
	if l == nil {
		return 0
	}
	next := make(map[string]struct{}, len(allowed))
	for _, user := range allowed {
		next[user] = struct{}{}
	}
	l.mu.Lock()
	gone := make(map[string]struct{}, len(removed))
	for user := range l.allowed[tag] {
		if _, kept := next[user]; !kept {
			gone[user] = struct{}{}
		}
	}
	for _, user := range removed {
		// A credential change shows up as Deleted+Added under the same runtime
		// key; only a key absent from the committed set actually lost access.
		if _, kept := next[user]; kept {
			continue
		}
		gone[user] = struct{}{}
	}
	l.allowed[tag] = next
	var closing []*activeLink
	for user := range gone {
		for entry := range l.live[tag][user] {
			closing = append(closing, entry)
		}
		delete(l.live[tag], user)
	}
	if len(l.live[tag]) == 0 {
		delete(l.live, tag)
	}
	l.mu.Unlock()
	for _, entry := range closing {
		if entry.conn != nil {
			_ = entry.conn.Close()
		}
		common.Close(entry.link.Writer)
		common.Interrupt(entry.link.Reader)
	}
	return len(closing)
}

// clear drops every record of a node whose outbound is being removed.
func (l *activeLinks) clear(tag string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.allowed, tag)
	delete(l.live, tag)
	l.mu.Unlock()
}
