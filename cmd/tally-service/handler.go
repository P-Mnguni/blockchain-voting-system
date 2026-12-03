package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/blockchain-voting-system/pkg/fabricclient"
	"github.com/blockchain-voting-system/pkg/tally"
)

// Handler wraps tally.Service with HTTP endpoints.
type Handler struct {
	Service          *tally.Service
	Fabric           fabricclient.Client
	CeremonyDir      string
	PassphrasePrefix string
}

// Tally handles both POST and GET for /tally/{electionID}.
//
//	POST /tally/{id}        — run the full ceremony, return final result
//	POST /tally/{id} (SSE)  — stream progress events (Accept: text/event-stream)
//	GET  /tally/{id}        — fetch the published result
func (h *Handler) Tally(w http.ResponseWriter, r *http.Request) {
	electionID := strings.TrimPrefix(r.URL.Path, "/tally/")
	if electionID == "" || strings.Contains(electionID, "/") {
		writeError(w, http.StatusBadRequest, "invalid election ID")
		return
	}

	switch r.Method {
	case http.MethodPost:
		if wantsSSE(r) {
			h.runCeremonySSE(w, r, electionID)
		} else {
			h.runCeremonyJSON(w, r, electionID)
		}
	case http.MethodGet:
		h.getResult(w, electionID)
	default:
		writeError(w, http.StatusMethodNotAllowed, "POST or GET only")
	}
}

// wantsSSE reports whether the client accepts an SSE stream.
func wantsSSE(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "text/event-stream")
}

// --- Non-streaming path (backward compatible) ---

func (h *Handler) runCeremonyJSON(w http.ResponseWriter, r *http.Request, electionID string) {
	var req struct {
		CeremonyDir string `json:"ceremonyDir"`
	}
	if r.Body != nil && r.ContentLength > 0 {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}

	ceremonyDir := h.CeremonyDir
	if req.CeremonyDir != "" {
		ceremonyDir = req.CeremonyDir
	}

	log.Printf("[tally-service] running ceremony for election %q (ceremonyDir=%s)",
		electionID, ceremonyDir)

	cfg := tally.Config{
		ElectionID:       electionID,
		CeremonyDir:      ceremonyDir,
		PassphrasePrefix: h.PassphrasePrefix,
		Fabric:           h.Fabric,
		// No Progress callback — synchronous run
	}

	result, err := h.Service.Run(cfg)
	if err != nil {
		msg := err.Error()
		if isClientError(msg) {
			log.Printf("[tally-service] client error: %v", err)
			writeError(w, http.StatusBadRequest, msg)
		} else {
			log.Printf("[tally-service] ceremony failed: %v", err)
			writeError(w, http.StatusInternalServerError, "ceremony failed: "+msg)
		}
		return
	}

	writeJSON(w, http.StatusOK, result)
}

// --- SSE streaming path ---

func (h *Handler) runCeremonySSE(w http.ResponseWriter, r *http.Request, electionID string) {
	var req struct {
		CeremonyDir string `json:"ceremonyDir"`
	}
	if r.Body != nil && r.ContentLength > 0 {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}

	ceremonyDir := h.CeremonyDir
	if req.CeremonyDir != "" {
		ceremonyDir = req.CeremonyDir
	}

	log.Printf("[tally-service] running ceremony (SSE) for election %q", electionID)

	// Verify the response supports streaming
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError,
			"streaming not supported by server")
		return
	}

	// Set SSE headers
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable nginx buffering
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	// Serialize events to the response body
	var mu sync.Mutex
	emitEvent := func(event tally.ProgressEvent) {
		data, err := tally.MarshalEvent(event)
		if err != nil {
			log.Printf("[tally-service] marshal event failed: %v", err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if _, err := w.Write(data); err != nil {
			log.Printf("[tally-service] write event failed: %v", err)
			return
		}
		flusher.Flush()
	}

	// Run the ceremony with the callback
	cfg := tally.Config{
		ElectionID:       electionID,
		CeremonyDir:      ceremonyDir,
		PassphrasePrefix: h.PassphrasePrefix,
		Fabric:           h.Fabric,
		Progress:         emitEvent,
	}

	result, err := h.Service.Run(cfg)

	// Emit a terminal event with the result (or error)
	if err != nil {
		emitEvent(tally.ProgressEvent{
			Step:    tally.TotalTallySteps,
			Total:   tally.TotalTallySteps,
			Phase:   tally.PhaseFailed,
			Status:  "failed",
			Message: "Ceremony failed",
			Detail:  err.Error(),
		})
		return
	}

	// Send the final result as a distinct event type
	finalData, err := json.Marshal(result)
	if err != nil {
		log.Printf("[tally-service] marshal result failed: %v", err)
		return
	}
	mu.Lock()
	_, _ = fmt.Fprintf(w, "event: result\ndata: %s\n\n", finalData)
	mu.Unlock()
	flusher.Flush()
}

// --- GET /tally/{electionID} ---

func (h *Handler) getResult(w http.ResponseWriter, electionID string) {
	result, err := h.Service.GetResult(h.Fabric, electionID)
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "not published") {
			writeError(w, http.StatusNotFound, msg)
			return
		}
		log.Printf("[tally-service] get result failed: %v", err)
		writeError(w, http.StatusInternalServerError, "get result failed: "+msg)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// --- Health check ---

func (h *Handler) Healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

// --- helpers ---

// isClientError decides whether an error should map to 4xx or 5xx.
func isClientError(msg string) bool {
	for _, s := range []string{
		"required",
		"no ballots",
		"not found",
		"not published",
		"invalid",
		"not in FROZEN",
		"not in VOTING",
		"not accepting ballots",
		"already published",
		"already tallied",
		"need ",
		"missing",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
