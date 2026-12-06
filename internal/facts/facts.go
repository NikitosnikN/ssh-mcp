package facts

import "time"

// Facts is a parsed host snapshot. Zero values mean "unknown/absent".
type Facts struct {
	Hostname       string        `json:"hostname,omitempty"`
	OS             string        `json:"os,omitempty"`
	Kernel         string        `json:"kernel,omitempty"`
	Uptime         time.Duration `json:"uptime_ns,omitempty"`
	Load           [3]float64    `json:"load"`
	CPUs           int           `json:"cpus,omitempty"`
	MemTotal       uint64        `json:"mem_total,omitempty"`
	MemUsed        uint64        `json:"mem_used,omitempty"`
	SwapTotal      uint64        `json:"swap_total,omitempty"`
	SwapUsed       uint64        `json:"swap_used,omitempty"`
	Disks          []Disk        `json:"disks,omitempty"`
	Raid           []Raid        `json:"raid,omitempty"`
	FailedUnits    []string      `json:"failed_units,omitempty"`
	TopCPU         []Proc        `json:"top_cpu,omitempty"`
	TopMem         []Proc        `json:"top_mem,omitempty"`
	Ports          []Port        `json:"ports,omitempty"`
	Docker         *Docker       `json:"docker,omitempty"`
	RebootRequired bool          `json:"reboot_required"`
	Upgradable     int           `json:"upgradable"` // -1 = unknown
	NTPSynced      *bool         `json:"ntp_synced,omitempty"`
	Errors         []string      `json:"errors,omitempty"`
	Bwrap          bool          `json:"bwrap"`
}

// Disk is one real (non-virtual) filesystem. Sizes are in bytes.
type Disk struct {
	Mount string `json:"mount"`
	FS    string `json:"fs,omitempty"`
	Size  uint64 `json:"size"`
	Used  uint64 `json:"used"`
	Pct   int    `json:"pct"`
}

// Raid is one md array from /proc/mdstat.
type Raid struct {
	Name     string `json:"name"`
	Level    string `json:"level"`
	State    string `json:"state"` // "ok", "degraded", "resync", ...
	Degraded bool   `json:"degraded"`
}

// Proc is one process from the top-N lists.
type Proc struct {
	PID  int     `json:"pid"`
	User string  `json:"user,omitempty"`
	Cmd  string  `json:"cmd"`
	CPU  float64 `json:"cpu"`
	Mem  float64 `json:"mem"`
}

// Port is one listening TCP socket.
type Port struct {
	Proto  string `json:"proto"`
	Addr   string `json:"addr"`
	Port   int    `json:"port"`
	Proc   string `json:"proc,omitempty"`
	Public bool   `json:"public"`
}

// Docker summarizes containers; Bad lists unhealthy/restarting/dead ones.
type Docker struct {
	Running int      `json:"running"`
	Total   int      `json:"total"`
	Bad     []string `json:"bad,omitempty"`
}
