package idliroh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/tmc/go-iroh-experiments/idliroh/proto"
)

var _ proto.Handler = (*Store)(nil)

type watcher struct {
	prefix string
	ch     chan proto.Event
}

// ErrEmptyKey is returned by [Store.Put] when called with an empty key.
var ErrEmptyKey = errors.New("idliroh: empty key")

// Store is an in-memory watchable key-value store implementing [proto.Handler].
// The zero value is ready to use.
type Store struct {
	mu       sync.Mutex
	version  uint64
	entries  map[string]proto.Entry
	watchers map[*watcher]struct{}
}

// NewStore returns an empty [Store].
func NewStore() *Store {
	return &Store{}
}

// Put stores key and value, increments the store version, and notifies matching watchers.
// It returns [ErrEmptyKey] if req.Key is empty.
func (s *Store) Put(_ context.Context, _ *proto.Call, req *proto.PutRequest) (*proto.PutResponse, error) {
	if req.Key == "" {
		return nil, ErrEmptyKey
	}
	entry := s.put(req.Key, req.Value)
	return &proto.PutResponse{Version: entry.Version}, nil
}

// Get returns the current entry for key, or a nil Entry if absent.
func (s *Store) Get(_ context.Context, _ *proto.Call, req *proto.GetRequest) (*proto.GetResponse, error) {
	return &proto.GetResponse{Entry: s.get(req.Key)}, nil
}

// Watch sends a sorted snapshot of existing entries matching req.Prefix followed
// by live updates until ctx is canceled or send returns an error.
func (s *Store) Watch(ctx context.Context, _ *proto.Call, req *proto.WatchRequest, send func(*proto.Event) error) error {
	w := &watcher{
		prefix: req.Prefix,
		ch:     make(chan proto.Event, 64),
	}

	s.mu.Lock()
	var snapshot []proto.Entry
	for k, e := range s.entries {
		if strings.HasPrefix(k, req.Prefix) {
			snapshot = append(snapshot, cloneEntry(e))
		}
	}
	if s.watchers == nil {
		s.watchers = make(map[*watcher]struct{})
	}
	s.watchers[w] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.watchers, w)
		s.mu.Unlock()
	}()

	slices.SortFunc(snapshot, func(a, b proto.Entry) int {
		return strings.Compare(a.Key, b.Key)
	})
	for _, e := range snapshot {
		if err := send(&proto.Event{Kind: proto.EventKindPut, Entry: e}); err != nil {
			return err
		}
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev := <-w.ch:
			if err := send(&ev); err != nil {
				return err
			}
		}
	}
}

// BatchPut applies a stream of puts and returns the item count and latest version.
func (s *Store) BatchPut(_ context.Context, _ *proto.Call, recv *proto.StreamReceiver[proto.PutRequest]) (*proto.BatchPutResponse, error) {
	var count, latest uint64
	for {
		req, err := recv.Recv()
		if errors.Is(err, io.EOF) {
			return &proto.BatchPutResponse{
				Count:         count,
				LatestVersion: latest,
			}, nil
		}
		if err != nil {
			return nil, err
		}
		entry := s.put(req.Key, req.Value)
		count++
		latest = entry.Version
	}
}

// Sync handles a bidirectional stream of reads (nil Value) and writes (non-nil Value).
func (s *Store) Sync(_ context.Context, _ *proto.Call, recv *proto.StreamReceiver[proto.SyncRequest], send func(*proto.SyncResponse) error) error {
	for {
		req, err := recv.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var entry *proto.Entry
		if req.Value != nil {
			e := s.put(req.Key, *req.Value)
			entry = &e
		} else {
			entry = s.get(req.Key)
		}
		if err := send(&proto.SyncResponse{Entry: entry}); err != nil {
			return err
		}
	}
}

func (s *Store) put(key string, value []byte) proto.Entry {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.entries == nil {
		s.entries = make(map[string]proto.Entry)
	}
	s.version++
	e := proto.Entry{
		Key:     key,
		Value:   bytes.Clone(value),
		Version: s.version,
	}
	s.entries[key] = e

	for w := range s.watchers {
		if !strings.HasPrefix(key, w.prefix) {
			continue
		}
		ev := proto.Event{Kind: proto.EventKindPut, Entry: cloneEntry(e)}
		select {
		case w.ch <- ev:
		default:
		}
	}
	return cloneEntry(e)
}

func (s *Store) get(key string) *proto.Entry {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[key]
	if !ok {
		return nil
	}
	cp := cloneEntry(e)
	return &cp
}

func cloneEntry(e proto.Entry) proto.Entry {
	return proto.Entry{
		Key:     e.Key,
		Value:   bytes.Clone(e.Value),
		Version: e.Version,
	}
}
