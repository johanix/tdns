package tdns

import (
	"slices"
	"sync"

	core "github.com/johanix/tdns/v2/core"
)

// RRTypeStore is the RRsets of one owner name. There is one per name in a zone,
// and a name has a handful of types, so they are kept in a slice and searched.
type RRTypeStore struct {
	mu   sync.RWMutex
	sets []typedRRset
}

type typedRRset struct {
	rrtype uint16
	rrset  core.RRset
}

func NewRRTypeStore() *RRTypeStore {
	return &RRTypeStore{}
}

// index is where key is in sets, or -1. The caller holds mu.
func (s *RRTypeStore) index(key uint16) int {
	for i := range s.sets {
		if s.sets[i].rrtype == key {
			return i
		}
	}
	return -1
}

func (s *RRTypeStore) Get(key uint16) (core.RRset, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if i := s.index(key); i >= 0 {
		return s.sets[i].rrset, true
	}
	return core.RRset{}, false
}

// GetOnlyRRSet returns the RRset for key, or zero-value RRset if not found.
func (s *RRTypeStore) GetOnlyRRSet(key uint16) core.RRset {
	rrset, _ := s.Get(key)
	return rrset
}

func (s *RRTypeStore) Set(key uint16, value core.RRset) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.index(key); i >= 0 {
		s.sets[i].rrset = value
		return
	}
	s.sets = append(s.sets, typedRRset{rrtype: key, rrset: value})
}

func (s *RRTypeStore) Delete(key uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.index(key); i >= 0 {
		s.sets = slices.Delete(s.sets, i, i+1)
	}
}

func (s *RRTypeStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sets)
}

// Keys returns the types held, in the order they were first set.
func (s *RRTypeStore) Keys() []uint16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keys := make([]uint16, len(s.sets))
	for i := range s.sets {
		keys[i] = s.sets[i].rrtype
	}
	return keys
}

func NewOwnerData(name string) *OwnerData {
	return &OwnerData{
		Name:    name,
		RRtypes: NewRRTypeStore(),
	}
}
