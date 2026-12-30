package main

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

func (s *Server) simple(verb string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.run(w, r, verb, "") }
}

func (s *Server) showClient(w http.ResponseWriter, r *http.Request) {
	s.run(w, r, "show-client", r.PathValue("name"))
}

// Read the bearer link only on explicit request. Never pass it in an API URL.
func (s *Server) subscription(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !clientNameRE.MatchString(name) {
		writeError(w, http.StatusBadRequest, "invalid client")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	switch r.Method {
	case http.MethodGet:
		s.run(w, r, "subscription", name)
	case http.MethodPost:
		var body struct {
			Format string `json:"format"`
		}
		if err := decodeRequest(w, r, 256, &body); err != nil {
			writeError(w, http.StatusBadRequest, "bad subscription request")
			return
		}
		s.run(w, r, "subscribe", name+" "+body.Format)
	case http.MethodDelete:
		s.run(w, r, "unsubscribe", name)
	default:
		writeError(w, http.StatusMethodNotAllowed, "unsupported method")
	}
}

// This only records a signed snapshot; it never connects to or modifies a remote server.
func (s *Server) verifyStandby(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Receipt string `json:"receipt"`
	}
	if err := decodeRequest(w, r, 1024, &body); err != nil {
		writeError(w, http.StatusBadRequest, "bad receipt request")
		return
	}
	s.run(w, r, "verify-standby", strings.TrimSpace(body.Receipt))
}

func (s *Server) run(w http.ResponseWriter, r *http.Request, verb, arg string) {
	if err := ValidRequest(verb, arg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	busy := s.busy
	s.mu.Unlock()
	if busy {
		writeError(w, http.StatusConflict, "a client change is running; try again when it finishes")
		return
	}
	limit := 2 * time.Minute
	if verb == "check-russia" {
		limit = 4 * time.Minute
	}
	s.callMu.Lock()
	// the budget starts once we hold the turn: time spent queued must not eat it
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	res, err := s.helper.Call(ctx, verb, arg, nil)
	cancel()
	s.callMu.Unlock()
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if res.Code == helperBusyCode {
		writeError(w, http.StatusServiceUnavailable, busyText(res))
		return
	}
	if res.Code != 0 || res.JSON == nil {
		writeError(w, http.StatusConflict, res.ErrorText())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(res.JSON)
}

// helperBusyCode: the helper's exit code when the installer lock is taken (an install or
// another change is running).
const helperBusyCode = 75

var digitsRE = regexp.MustCompile(`^[0-9]{1,16}$`)

func busyText(res *HelperResult) string {
	for _, l := range res.Log {
		if strings.Contains(l, "ERROR: ") {
			return res.ErrorText()
		}
	}
	return "the server is busy (an install is running); try again in a few minutes"
}

func (s *Server) addClient(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeRequest(w, r, 1024, &body); err != nil {
		writeError(w, http.StatusBadRequest, "bad request")
		return
	}
	s.change(w, r, "add-client", body.Name)
}

func (s *Server) resetClient(w http.ResponseWriter, r *http.Request) {
	s.change(w, r, "reset-client", r.PathValue("name"))
}

func (s *Server) removeClient(w http.ResponseWriter, r *http.Request) {
	s.change(w, r, "remove-client", r.PathValue("name"))
}

// setLimits: {"limit": bytes|null, "expires": "YYYY-MM-DD"|null, "reset": "none|daily|weekly|monthly"};
// all three keys are required, so a missing one never clears a setting by accident.
func (s *Server) setLimits(w http.ResponseWriter, r *http.Request) {
	var raw map[string]json.RawMessage
	if err := decodeRequest(w, r, 1024, &raw); err != nil || len(raw) != 3 {
		writeError(w, http.StatusBadRequest, "bad request")
		return
	}
	var body struct {
		Limit   *json.Number
		Expires *string
		Reset   *string
	}
	for _, k := range []string{"limit", "expires", "reset"} {
		if _, ok := raw[k]; !ok {
			writeError(w, http.StatusBadRequest, "bad request: "+k+" is missing")
			return
		}
	}
	dec := func(k string, v any) bool { return json.Unmarshal(raw[k], v) == nil }
	if !dec("limit", &body.Limit) || !dec("expires", &body.Expires) || !dec("reset", &body.Reset) || body.Reset == nil {
		writeError(w, http.StatusBadRequest, "bad request")
		return
	}
	var limit *int64
	if body.Limit != nil {
		if !digitsRE.MatchString(body.Limit.String()) {
			writeError(w, http.StatusBadRequest, "the limit is a whole number of bytes (1-16 digits) or null")
			return
		}
		n, err := strconv.ParseInt(body.Limit.String(), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad limit")
			return
		}
		limit = &n
	}
	exp := ""
	if body.Expires != nil {
		exp = *body.Expires
	}
	s.change(w, r, "set-client", SetClientArg(r.PathValue("name"), limit, exp, *body.Reset))
}

func (s *Server) disableClient(w http.ResponseWriter, r *http.Request) {
	s.change(w, r, "disable-client", r.PathValue("name"))
}

func (s *Server) enableClient(w http.ResponseWriter, r *http.Request) {
	s.change(w, r, "enable-client", r.PathValue("name"))
}

// change streams a client change as NDJSON: {"step":…} lines, then {"result":…} or {"error":…}.
// It runs to the end even if the browser goes away: the installer finishes or rolls back.
func (s *Server) change(w http.ResponseWriter, r *http.Request, verb, name string) {
	if err := ValidRequest(verb, name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "another change is running; wait for it to finish")
		return
	}
	s.busy = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.busy = false; s.mu.Unlock() }()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	var wmu sync.Mutex
	emit := func(v any) {
		wmu.Lock()
		defer wmu.Unlock()
		if enc.Encode(v) == nil && flusher != nil {
			flusher.Flush()
		}
	}
	s.callMu.Lock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Minute)
	res, err := s.helper.Call(ctx, verb, name, func(ev HelperEvent) {
		if ev.Kind == "step" {
			emit(map[string]string{"step": ev.Text})
		}
	})
	cancel()
	s.callMu.Unlock()
	switch {
	case err != nil:
		emit(map[string]string{"error": err.Error() + "; the change may still finish on the server: check the list"})
	case res.Code == helperBusyCode:
		emit(map[string]string{"error": busyText(res)})
	case res.Code != 0 || res.JSON == nil:
		emit(map[string]string{"error": res.ErrorText()})
	default:
		emit(map[string]json.RawMessage{"result": res.JSON})
	}
}
