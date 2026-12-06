package exec

import "context"

// Info returns a snapshot of job id with its state refreshed from the host
// (remote jobs). Unlike Read and Wait it does not consume any output.
func (m *Jobs) Info(ctx context.Context, id string) (JobInfo, error) {
	j, err := m.Get(id)
	if err != nil {
		return JobInfo{}, err
	}
	if !j.Channel {
		if err := m.refresh(ctx, j); err != nil {
			return JobInfo{}, err
		}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return JobInfo{
		ID: j.ID, Session: j.Session, Host: j.Host, Cmd: j.Cmd, Status: j.state,
		Exit: j.exit, Started: j.Started, Channel: j.Channel,
	}, nil
}
