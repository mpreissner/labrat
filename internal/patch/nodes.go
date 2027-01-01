package patch

import (
	"context"
	"strconv"

	"github.com/mpreissner/labrat/internal/store"
)

// Per-node apply limits. Applies and rollbacks reboot guests and write
// snapshots, so too many at once on one Proxmox node starve it of I/O. A job
// that finds its node full does not hold a worker: it is parked in waiting
// and requeued when a slot frees, so scans keep running.

// Limits on patch_per_node.
const (
	DefaultPerNode = 1
	MaxPerNode     = 16
)

// nodeSlots is guarded by Runner.mu.
type nodeSlots struct {
	running  map[string]int     // node -> guest applies and rollbacks running
	locked   map[string]bool    // node -> a node apply is running
	waiting  map[string][]int64 // node -> parked job IDs, first in first out
	reserved map[int64]bool     // jobs requeued by release, whose slot is already taken
	nodeJob  map[int64]bool     // parked jobs that apply a node itself
}

func (s *nodeSlots) init() {
	if s.running == nil {
		s.running = map[string]int{}
		s.locked = map[string]bool{}
		s.waiting = map[string][]int64{}
		s.reserved = map[int64]bool{}
		s.nodeJob = map[int64]bool{}
	}
}

func (s *nodeSlots) fits(node string, isNode bool, limit int) bool {
	if s.locked[node] {
		return false
	}
	if isNode {
		return s.running[node] == 0
	}
	return s.running[node] < limit
}

func (s *nodeSlots) take(node string, isNode bool) {
	if isNode {
		s.locked[node] = true
	} else {
		s.running[node]++
	}
}

// PerNode returns the patch_per_node setting.
func (r *Runner) PerNode(ctx context.Context) int {
	n, err := strconv.Atoi(r.Store.Setting(ctx, "patch_per_node"))
	if err != nil || n < 1 {
		return DefaultPerNode
	}
	return min(n, MaxPerNode)
}

// acquire takes a slot on the node for a job, or parks the job behind the
// others waiting for that node and returns false.
// A job cancelled while it waited is neither run nor parked; if release had
// already reserved its slot, acquire returns true and the job's release,
// after ClaimJob fails, hands the slot on.
func (r *Runner) acquire(ctx context.Context, j *store.Job, node string, isNode bool) bool {
	id := j.ID
	limit := r.PerNode(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	s := &r.slots
	s.init()
	if s.reserved[id] {
		delete(s.reserved, id)
		return true
	}
	if j.Status != "queued" {
		return false
	}
	if len(s.waiting[node]) == 0 && s.fits(node, isNode, limit) {
		s.take(node, isNode)
		return true
	}
	s.waiting[node] = append(s.waiting[node], id)
	if isNode {
		s.nodeJob[id] = true
		r.logf(ctx, id, "waiting for guest applies on node %s to finish", node)
	} else if s.locked[node] {
		r.logf(ctx, id, "waiting for node %s (node apply running)", node)
	} else {
		r.logf(ctx, id, "waiting for node %s (%d of %d busy)", node, s.running[node], limit)
	}
	return false
}

// release frees a job's slot and requeues the parked jobs that now fit, in
// order. A node apply at the head blocks the guest jobs behind it, so it is
// not starved.
func (r *Runner) release(ctx context.Context, node string, isNode bool) {
	limit := r.PerNode(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	s := &r.slots
	s.init()
	if isNode {
		delete(s.locked, node)
	} else if s.running[node] > 0 {
		s.running[node]--
	}
	for len(s.waiting[node]) > 0 {
		id := s.waiting[node][0]
		nj := s.nodeJob[id]
		if !s.fits(node, nj, limit) {
			break
		}
		s.waiting[node] = s.waiting[node][1:]
		delete(s.nodeJob, id)
		select {
		case r.queue <- id:
			s.take(node, nj)
			s.reserved[id] = true
		default:
			_ = r.Store.FinishJob(context.WithoutCancel(ctx), id, "failed", "job queue is full")
		}
	}
	if len(s.waiting[node]) == 0 {
		delete(s.waiting, node)
	}
}

// Waiting returns the jobs parked for a full node, by job ID.
func (r *Runner) Waiting() map[int64]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[int64]string{}
	for node, ids := range r.slots.waiting {
		for _, id := range ids {
			out[id] = node
		}
	}
	return out
}
