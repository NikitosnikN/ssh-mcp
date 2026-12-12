package forward

import (
	"sort"
	"strconv"
	"time"
)

// Get returns the forward id if it belongs to namespace ns.
func (m *Manager) Get(ns, id string) (*Forward, error) {
	m.init()
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.fwds[id]
	if f == nil || f.spec.Namespace != ns {
		return nil, ErrNotFound
	}
	return f, nil
}

// Close stops the forward id of namespace ns and returns its final state.
func (m *Manager) Close(ns, id string) (Info, error) {
	f, err := m.Get(ns, id)
	if err != nil {
		return Info{}, err
	}
	m.mu.Lock()
	delete(m.fwds, id)
	m.mu.Unlock()
	f.stop()
	f.setState(StateClosed, "", 0, time.Time{})
	return f.Info(), nil
}

// CloseWhere stops every forward matching keep and returns their snapshots.
func (m *Manager) CloseWhere(match func(Info) bool) []Info {
	m.init()
	m.mu.Lock()
	var hit []*Forward
	for id, f := range m.fwds {
		if match(f.Info()) {
			hit = append(hit, f)
			delete(m.fwds, id)
		}
	}
	m.mu.Unlock()
	out := make([]Info, 0, len(hit))
	for _, f := range hit {
		f.stop()
		f.setState(StateClosed, "", 0, time.Time{})
		out = append(out, f.Info())
	}
	sortInfos(out)
	return out
}

// List returns the forwards of namespace ns, ordered by id.
func (m *Manager) List(ns string) []Info {
	m.init()
	m.mu.Lock()
	var out []Info
	for _, f := range m.fwds {
		if f.spec.Namespace == ns {
			out = append(out, f.Info())
		}
	}
	m.mu.Unlock()
	sortInfos(out)
	return out
}

func sortInfos(in []Info) {
	sort.Slice(in, func(i, j int) bool {
		a, _ := strconv.Atoi(in[i].ID[1:])
		b, _ := strconv.Atoi(in[j].ID[1:])
		return a < b
	})
}

// Shutdown stops every forward; Open fails afterwards.
func (m *Manager) Shutdown() {
	m.init()
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.CloseWhere(func(Info) bool { return true })
	m.cancel()
	m.wg.Wait()
}
