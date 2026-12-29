package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBoundedRequest(t *testing.T) {
	const payload = `{"password":"example"}`
	for _, tc := range []struct {
		name string
		body string
		ok   bool
	}{
		{"single", payload, true},
		{"whitespace", payload + " \n", true},
		{"boundary", payload + strings.Repeat(" ", 64-len(payload)), true},
		{"one byte over", payload + strings.Repeat(" ", 65-len(payload)), false},
		{"second value", payload + "{}", false},
		{"trailing data", payload + "x", false},
		{"unknown field", `{"password":"example","extra":true}`, false},
		{"wrong type", `{"password":1}`, false},
		{"empty", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dst struct {
				Password string `json:"password"`
			}
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
			err := decodeRequest(httptest.NewRecorder(), r, 64, &dst)
			if (err == nil) != tc.ok || (tc.ok && dst.Password != "example") {
				t.Fatalf("valid=%t, want %t", err == nil, tc.ok)
			}
		})
	}
}

func TestMalformedLoginRejectedBeforeAuthentication(t *testing.T) {
	for _, body := range []string{`{"unexpected":1}`, "{}{}", "{}" + strings.Repeat(" ", 4096)} {
		s := &Server{}
		r := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
		w := httptest.NewRecorder()
		s.login(w, r)
		if w.Code != http.StatusBadRequest || w.Header().Get("Set-Cookie") != "" || s.failCount != 0 {
			t.Fatalf("unexpected result for malformed login: code=%d failures=%d", w.Code, s.failCount)
		}
	}
}
