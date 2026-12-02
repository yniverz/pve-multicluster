// Package httpx holds the hub API's JSON envelope and error shape.
//
// Success: {"data": ...}. Failure: {"error": {"code", "message", "fields"}}.
package httpx

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
)

// MaxBodyBytes limits hub API request bodies.
const MaxBodyBytes = 1 << 20

// Error is an API error with an HTTP status and a stable snake_case code.
type Error struct {
	Status  int               `json:"-"`
	Code    string            `json:"code"`
	Message string            `json:"message,omitempty"`
	Fields  map[string]string `json:"fields,omitempty"`
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Code + ": " + e.Message
	}
	return e.Code
}

// Errorf builds an *Error.
func Errorf(status int, code, format string, args ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

// FieldError builds a 400 validation error for one field.
func FieldError(field, why string) *Error {
	return &Error{Status: http.StatusBadRequest, Code: "invalid_input", Message: "invalid input", Fields: map[string]string{field: why}}
}

// Common errors.
var (
	ErrUnauthorized = &Error{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "not logged in"}
	ErrForbidden    = &Error{Status: http.StatusForbidden, Code: "forbidden", Message: "not allowed"}
	ErrNotFound     = &Error{Status: http.StatusNotFound, Code: "not_found", Message: "not found"}
	ErrCSRF         = &Error{Status: http.StatusForbidden, Code: "csrf_failed", Message: "missing or invalid CSRF token"}
	ErrOrigin       = &Error{Status: http.StatusForbidden, Code: "origin_mismatch", Message: "request origin not allowed"}
	ErrInternal     = &Error{Status: http.StatusInternalServerError, Code: "internal", Message: "internal error"}
)

// WriteData writes {"data": v} with status 200.
func WriteData(w http.ResponseWriter, v any) {
	writeJSON(w, http.StatusOK, struct {
		Data any `json:"data"`
	}{v})
}

// ErrorHeader carries the hub's error code on every hub error answer.
const ErrorHeader = "X-PVEMC-Error"

// WriteError writes err as the error envelope. Errors that are not *Error
// are logged and reported as 500 without detail.
func WriteError(w http.ResponseWriter, err error) {
	var e *Error
	if !errors.As(err, &e) {
		slog.Error("internal error", "err", err)
		e = ErrInternal
	}
	// the code also as a header, the same as on hub errors under /c/<cluster>/api2/ (the browser
	// tells "hub session lost" from "this cluster's login is gone" by it)
	w.Header().Set(ErrorHeader, e.Code)
	writeJSON(w, e.Status, struct {
		Error *Error `json:"error"`
	}{e})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// DecodeJSON decodes a JSON request body (at most MaxBodyBytes) into v.
func DecodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	body := http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	dec := json.NewDecoder(body)
	if err := dec.Decode(v); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return Errorf(http.StatusRequestEntityTooLarge, "body_too_large", "request body too large")
		}
		return Errorf(http.StatusBadRequest, "bad_request", "invalid JSON body")
	}
	if _, err := dec.Token(); err != io.EOF {
		return Errorf(http.StatusBadRequest, "bad_request", "unexpected data after JSON body")
	}
	return nil
}
