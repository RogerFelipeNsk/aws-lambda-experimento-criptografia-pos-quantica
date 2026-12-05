// Package records is the protected API that persists items bound to the authorizer subject.
package records

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	pqcrypto "apigw-authorizer/internal/crypto"
	"apigw-authorizer/internal/lambdahttp"
	"apigw-authorizer/internal/observability"
	"apigw-authorizer/internal/store"
)

const maxBodyBytes = 64 << 10

// Options configures the protected API.
type Options struct {
	Store  store.Store
	Log    *observability.Logger
	Now    func() time.Time
	InitUs int64
}

// API serves POST/GET /{alg}/records routes. Algorithm is taken from the path
// and must match the authorizer identity; it is never taken from the client body.
type API struct {
	store  store.Store
	log    *observability.Logger
	now    func() time.Time
	initUs int64
	mux    *http.ServeMux
}

type createRequest struct {
	Body string `json:"body,omitempty"`
}

type recordResponse struct {
	ID        string `json:"id"`
	Sub       string `json:"sub"`
	Alg       string `json:"alg"`
	Role      string `json:"role"`
	CreatedAt int64  `json:"created_at"`
}

type errorBody struct {
	Error string `json:"error"`
}

// New wires method-aware protected routes.
func New(opts Options) *API {
	if opts.Store == nil {
		panic("records: store is required")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Log == nil {
		opts.Log = observability.Discard()
	}
	a := &API{store: opts.Store, log: opts.Log, now: opts.Now, initUs: opts.InitUs}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /ed25519/records", a.create(pqcrypto.AlgEd25519))
	mux.HandleFunc("GET /ed25519/records/{id}", a.get(pqcrypto.AlgEd25519))
	mux.HandleFunc("POST /mldsa/records", a.create(pqcrypto.AlgMLDSA65))
	mux.HandleFunc("GET /mldsa/records/{id}", a.get(pqcrypto.AlgMLDSA65))
	a.mux = mux
	return a
}

// Handler returns the mux for local HTTP and API Gateway HTTP API v2.
func (a *API) Handler() http.Handler { return a.mux }

func (a *API) create(routeAlg string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := a.requireIdentity(w, r, routeAlg, observability.OpPut)
		if !ok {
			return
		}
		var req createRequest
		if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, errEmptyBody) {
			a.fail(w, r, routeAlg, observability.OpPut, "bad_request", http.StatusBadRequest, 0)
			return
		}
		itemID, err := newID()
		if err != nil {
			a.fail(w, r, routeAlg, observability.OpPut, "internal_error", http.StatusInternalServerError, 0)
			return
		}
		rec := store.Record{
			ID:        itemID,
			Sub:       id.Sub,
			Alg:       routeAlg,
			Role:      id.Role,
			Body:      req.Body,
			CreatedAt: a.now().Unix(),
		}
		start := time.Now()
		err = a.store.Put(r.Context(), rec)
		durationUs := time.Since(start).Microseconds()
		if err != nil {
			a.fail(w, r, routeAlg, observability.OpPut, "internal_error", http.StatusInternalServerError, durationUs)
			return
		}
		a.log.Emit(r.Context(), observability.Record{
			Algorithm:  routeAlg,
			Operation:  observability.OpPut,
			DurationUs: durationUs,
			Result:     "ok",
		})
		writeJSON(w, http.StatusCreated, recordResponse{
			ID:        rec.ID,
			Sub:       rec.Sub,
			Alg:       rec.Alg,
			Role:      rec.Role,
			CreatedAt: rec.CreatedAt,
		})
	}
}

func (a *API) get(routeAlg string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := a.requireIdentity(w, r, routeAlg, observability.OpGet)
		if !ok {
			return
		}
		itemID := r.PathValue("id")
		if itemID == "" {
			a.fail(w, r, routeAlg, observability.OpGet, "bad_request", http.StatusBadRequest, 0)
			return
		}
		start := time.Now()
		rec, err := a.store.Get(r.Context(), id.Sub, itemID)
		durationUs := time.Since(start).Microseconds()
		if err != nil {
			if store.IsNotFound(err) {
				a.fail(w, r, routeAlg, observability.OpGet, "not_found", http.StatusNotFound, durationUs)
				return
			}
			a.fail(w, r, routeAlg, observability.OpGet, "internal_error", http.StatusInternalServerError, durationUs)
			return
		}
		a.log.Emit(r.Context(), observability.Record{
			Algorithm:  routeAlg,
			Operation:  observability.OpGet,
			DurationUs: durationUs,
			Result:     "ok",
		})
		writeJSON(w, http.StatusOK, recordResponse{
			ID:        rec.ID,
			Sub:       rec.Sub,
			Alg:       rec.Alg,
			Role:      rec.Role,
			CreatedAt: rec.CreatedAt,
		})
	}
}

func (a *API) requireIdentity(w http.ResponseWriter, r *http.Request, routeAlg, op string) (lambdahttp.Identity, bool) {
	id, ok := lambdahttp.IdentityFromContext(r.Context())
	if !ok || id.Sub == "" {
		a.fail(w, r, routeAlg, op, "unauthorized", http.StatusUnauthorized, 0)
		return lambdahttp.Identity{}, false
	}
	if id.Alg != routeAlg {
		a.fail(w, r, routeAlg, op, "algorithm_mismatch", http.StatusForbidden, 0)
		return lambdahttp.Identity{}, false
	}
	return id, true
}

func (a *API) fail(w http.ResponseWriter, r *http.Request, algorithm, op, code string, status int, durationUs int64) {
	a.log.Emit(r.Context(), observability.Record{
		Algorithm:  algorithm,
		Operation:  op,
		DurationUs: durationUs,
		Result:     code,
	})
	writeJSON(w, status, errorBody{Error: code})
}

var errEmptyBody = errors.New("empty body")

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return errEmptyBody
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	defer r.Body.Close()
	err := json.NewDecoder(r.Body).Decode(dst)
	if errors.Is(err, io.EOF) {
		return errEmptyBody
	}
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
