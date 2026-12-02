package cluster

import (
	"errors"
	"net/http"

	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/pve"
)

// ErrLoginRequired is the contract's answer when the user has no usable
// PVE credential for a cluster.
var ErrLoginRequired = &httpx.Error{Status: http.StatusUnauthorized, Code: "pve_login_required", Message: "log in to this cluster first"}

// HTTPError maps manager and PVE errors to API errors. Errors it does not
// know are returned unchanged (and become 500).
func HTTPError(err error) error {
	var he *httpx.Error
	var apiErr *pve.APIError
	var fpErr *pve.FingerprintError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &he):
		return he
	case errors.Is(err, ErrUnknownCluster):
		return &httpx.Error{Status: http.StatusNotFound, Code: "unknown_cluster", Message: "no such cluster"}
	case errors.Is(err, ErrNoCredential):
		return ErrLoginRequired
	case errors.Is(err, ErrNoTFAPending):
		return &httpx.Error{Status: http.StatusConflict, Code: "tfa_not_pending", Message: "no second factor pending; log in again"}
	case errors.Is(err, ErrBadTFAResponse):
		return httpx.FieldError("response", "invalid response")
	case errors.As(err, &fpErr):
		return &httpx.Error{Status: http.StatusBadGateway, Code: "pve_certificate_mismatch",
			Message: "the node presents a certificate that does not match the pinned fingerprint (now " + fpErr.Got + "); if the node's certificate was renewed, update the pin"}
	case errors.Is(err, pve.ErrUnreachable):
		return &httpx.Error{Status: http.StatusBadGateway, Code: "pve_unreachable", Message: "no node of this cluster is reachable"}
	case errors.As(err, &apiErr):
		if apiErr.Status == http.StatusUnauthorized {
			return &httpx.Error{Status: http.StatusUnauthorized, Code: "pve_auth_failed", Message: "Proxmox VE refused the credentials"}
		}
		return &httpx.Error{Status: http.StatusBadGateway, Code: "pve_error", Message: apiErr.Message, Fields: apiErr.Errors}
	}
	return err
}
