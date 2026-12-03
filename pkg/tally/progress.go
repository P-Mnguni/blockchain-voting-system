package tally

import (
	"encoding/json"
	"fmt"
)

// ProgressEvent represents a single step in the tally ceremony.
//
// Events are emitted in order as the ceremony progresses. A client
// consuming an SSE stream receives one event per step.
type ProgressEvent struct {
	Step    int    `json:"step"`             // 1-based step number
	Total   int    `json:"total"`            // total number of steps
	Phase   string `json:"phase"`            // machine-readable phase identifier
	Message string `json:"message"`          // human-readable description
	Status  string `json:"status"`           // "started", "done", "failed"
	Detail  string `json:"detail,omitempty"` // optional additional context
}

// Standard phase identifiers emitted by Service.Run.
const (
	PhaseFetchElection   = "fetch_election"
	PhaseLoadCeremony    = "load_ceremony"
	PhaseLoadShares      = "load_shares"
	PhasePartialDecrypt  = "partial_decrypt"
	PhaseCombinePartials = "combine_partials"
	PhaseGenerateProofs  = "generate_proofs"
	PhasePublish         = "publish"
	PhaseComplete        = "complete"
	PhaseFailed          = "failed"
)

// TotalTallySteps is the number of progress events emitted by a successful
// ceremony. Used to populate ProgressEvent.Total.
const TotalTallySteps = 6

// ProgressCallback is called for every progress event during a tally run.
//
// The callback receives events synchronously, in order. It must not block:
// long-running work (e.g., writing to a slow HTTP client) should be buffered
// or dropped rather than blocking the ceremony.
//
// A nil callback disables progress reporting (the ceremony runs normally but
// emits no events).
type ProgressCallback func(event ProgressEvent)

// emit calls the callback if non-nil, otherwise does nothing.
// Used internally by Service.Run to report progress without nil checks.
func emit(cb ProgressCallback, step int, phase, message, status, detail string) {
	if cb == nil {
		return
	}
	cb(ProgressEvent{
		Step:    step,
		Total:   TotalTallySteps,
		Phase:   phase,
		Message: message,
		Status:  status,
		Detail:  detail,
	})
}

// MarshalEvent encodes a ProgressEvent as an SSE data line.
//
// Format:
//
//	event: progress
//	data: {"step":1,"total":6,"phase":"fetch_election",...}
//
// The trailing blank line is required by the SSE spec to delimit events.
func MarshalEvent(e ProgressEvent) ([]byte, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("marshal progress event: %w", err)
	}
	out := fmt.Sprintf("event: progress\ndata: %s\n\n", data)
	return []byte(out), nil
}
