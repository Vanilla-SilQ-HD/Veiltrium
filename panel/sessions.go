package main

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"strconv"
	"time"
)

const (
	sessionCookie = "vt_session"
	sessionIdle   = 2 * time.Hour
	sessionMax    = 12 * time.Hour

	// Failed logins: the first loginFree are free, then every failure pauses all logins, for
	// loginPause doubling up to loginPauseMax. A day without failures (or a success) starts the
	// count again: longer than the longest pause, so the pause stays at its cap.
	loginFree     = 5
	loginPause    = time.Minute
	loginPauseMax = time.Hour
	loginForget   = 24 * time.Hour
)

type session struct {
	created, seen time.Time
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if err := decodeRequest(w, r, 4096, &body); err != nil {
		writeError(w, http.StatusBadRequest, "bad request")
		return
	}
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now := s.now()
	s.mu.Lock()
	if s.failCount > 0 && now.Sub(s.lastFail) > loginForget {
		s.failCount = 0
	}
	wait := s.lockedUntil.Sub(now)
	s.mu.Unlock()
	if wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeError(w, http.StatusTooManyRequests,
			"too many failed attempts; try again in "+strconv.Itoa((secs+59)/60)+" min")
		return
	}
	hash, err := readHash(s.authFile)
	if err != nil {
		log.Printf("login: %v", err)
		writeError(w, http.StatusServiceUnavailable, "no panel password is set: bash veiltrium.sh --panel-password")
		return
	}
	if !VerifyPassword(hash, body.Password) {
		s.mu.Lock()
		s.failCount++
		s.lastFail = now
		if n := s.failCount - loginFree; n >= 0 {
			pause := loginPauseMax
			if n < 7 { // 1, 2, 4 ... 64 min: the cap is reached before the shift overflows
				pause = min(loginPause<<n, loginPauseMax)
			}
			s.lockedUntil = now.Add(pause)
		}
		count := s.failCount
		s.mu.Unlock()
		log.Printf("login: wrong password (%d in a row)", count)
		time.Sleep(500 * time.Millisecond)
		writeError(w, http.StatusUnauthorized, "wrong password")
		return
	}
	id := randomID()
	s.mu.Lock()
	s.failCount = 0
	s.lockedUntil = time.Time{}
	s.sessions[id] = &session{created: now, seen: now}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionMax / time.Second)})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) authed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		ok := false
		if err == nil {
			now := s.now()
			s.mu.Lock()
			for id, se := range s.sessions { // drop expired sessions
				if now.Sub(se.seen) > sessionIdle || now.Sub(se.created) > sessionMax {
					delete(s.sessions, id)
				}
			}
			if se, found := s.sessions[c.Value]; found {
				se.seen = now
				ok = true
			}
			s.mu.Unlock()
		}
		if !ok {
			writeError(w, http.StatusUnauthorized, "sign in first")
			return
		}
		next(w, r)
	}
}

func randomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
