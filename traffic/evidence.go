package traffic

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrTrafficScopeDenied indicates a requested exchange or blob does not belong
// to the caller's task or intent scope.
var ErrTrafficScopeDenied = errors.New("流量不属于当前任务或意图范围")

// EvidenceScope constrains traffic reads to a single task (and optionally one
// intent within that task). Ownership is verified under Traffic.wmu alongside
// body reads so concurrent deletions or cross-task IDs cannot bypass isolation.
//
// VerifySessionID and VerifyStartedAt are optional active-verification markers
// used strictly to classify whether an already in-scope response was newly
// captured during the current verification session; they never filter reads.
type EvidenceScope struct {
	TaskID                string
	Hosts                 []string
	IntentID              int64
	IncludeTaskOnlyIntent bool
	VerifySessionID       string
	VerifyStartedAt       int64
}

// BlobScopeInfo reports how an in-scope spilled blob is referenced by matching
// exchanges.
type BlobScopeInfo struct {
	// IsResponse is true when at least one in-scope exchange references the blob
	// as its response body.
	IsResponse bool
	// IsCurrentSessionResponse is true when at least one in-scope exchange
	// freshly captured by the current verification session references the blob as
	// its response body.
	IsCurrentSessionResponse bool
}

// IsSessionCapture reports whether an in-scope exchange was newly captured
// during the verification session identified by sessionID (started at startedAt
// unix seconds):
//   - When meta.SessionID != "": must match sessionID (any other non-empty
//     session_id is always historical traffic).
//   - When meta.SessionID == "" (transparent tunnel without proxy sid tag):
//     requires startedAt > 0 && meta.TS >= startedAt.
func IsSessionCapture(meta ExchangeMeta, sessionID string, startedAt int64) bool {
	sid := strings.TrimSpace(meta.SessionID)
	want := strings.TrimSpace(sessionID)
	if sid != "" {
		return want != "" && sid == want
	}
	return startedAt > 0 && meta.TS >= startedAt
}

// IsCurrentSessionCapture reports whether an already-allowed exchange row
// belongs to this scope's active verification session.
func (s EvidenceScope) IsCurrentSessionCapture(meta ExchangeMeta) bool {
	return IsSessionCapture(meta, s.VerifySessionID, s.VerifyStartedAt)
}

func (s EvidenceScope) allows(meta ExchangeMeta) bool {
	if taskID := strings.TrimSpace(s.TaskID); taskID != "" {
		if meta.SandboxScope != "" || meta.SandboxOwnerID != "" {
			if meta.SandboxScope != "task" || meta.SandboxOwnerID != taskID {
				return false
			}
		} else if !hostMatchesScope(meta.Host, s.Hosts) {
			return false
		}
	}
	if s.IntentID > 0 {
		if s.IncludeTaskOnlyIntent {
			if meta.IntentID != s.IntentID && meta.IntentID != 0 {
				return false
			}
		} else if meta.IntentID != s.IntentID {
			return false
		}
	}
	return true
}

func hostMatchesScope(rawHost string, allowed []string) bool {
	h := strings.ToLower(strings.TrimSpace(rawHost))
	if h == "" || len(allowed) == 0 {
		return false
	}
	hn := strings.ToLower(hostOnly(h))
	for _, raw := range allowed {
		c := strings.ToLower(strings.TrimSpace(raw))
		if c == "" {
			continue
		}
		if strings.HasPrefix(c, "*.") {
			base := strings.TrimPrefix(c, "*.")
			if base != "" && (hn == base || strings.HasSuffix(hn, "."+base)) {
				return true
			}
			continue
		}
		if h == c || strings.HasPrefix(h, c+":") || hn == c {
			return true
		}
	}
	return false
}

// EvidenceExchange exposes complete captured bodies only during the callback.
// Readers are closed before releasing the writer lock, so host deletion cannot
// remove a blob between its index lookup and its evidence copy.
type EvidenceExchange struct {
	ID, URL, Method, ContentType string
	TS                           int64
	Status                       int
	ReqHead, RespHead            string
	ReqLen, RespLen              int64
	ReqHash, RespHash            string
	Request, Response            io.Reader
}

func (t *Traffic) ReadEvidence(ctx context.Context, ids []string, consume func(EvidenceExchange) error) error {
	return t.readEvidenceList(ctx, ids, nil, consume)
}

// ReadScopedEvidence verifies task/intent ownership under Traffic.wmu before
// reading any body or blob for each requested exchange ID.
func (t *Traffic) ReadScopedEvidence(ctx context.Context, ids []string, scope EvidenceScope, consume func(EvidenceExchange) error) error {
	return t.readEvidenceList(ctx, ids, &scope, consume)
}

func (t *Traffic) readEvidenceList(ctx context.Context, ids []string, scope *EvidenceScope, consume func(EvidenceExchange) error) error {
	if t == nil {
		return errors.New("流量录制存储不可用")
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := t.readEvidence(id, scope, consume); err != nil {
			return fmt.Errorf("流量 %s: %w", id, err)
		}
	}
	return nil
}

// GetScoped returns the raw request and response text of one exchange after
// verifying task/intent ownership under Traffic.wmu.
func (t *Traffic) GetScoped(ctx context.Context, id string, scope EvidenceScope) (req, resp string, meta ExchangeMeta, err error) {
	if t == nil {
		return "", "", ExchangeMeta{}, errors.New("流量录制存储不可用")
	}
	if err := ctx.Err(); err != nil {
		return "", "", ExchangeMeta{}, err
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", "", ExchangeMeta{}, err
	}
	meta = ExchangeMeta{ID: id}
	var reqLen, respLen int
	if err := t.db.QueryRow(`SELECT ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,COALESCE(sandbox_scope,''),COALESCE(sandbox_owner_id,''),COALESCE(container_id,''),COALESCE(session_id,''),COALESCE(intent_id,0),COALESCE(src_ip,'') FROM exchanges WHERE id=?`, id).
		Scan(&meta.TS, &meta.Host, &meta.Method, &meta.URLTemplate, &meta.URL, &meta.Status, &meta.ContentType, &reqLen, &respLen, &meta.Path, &meta.SandboxScope, &meta.SandboxOwnerID, &meta.ContainerID, &meta.SessionID, &meta.IntentID, &meta.SrcIP); err != nil {
		return "", "", ExchangeMeta{}, err
	}
	meta.RespLen = respLen
	if !scope.allows(meta) {
		return "", "", ExchangeMeta{}, fmt.Errorf("流量 %s: %w", id, ErrTrafficScopeDenied)
	}
	var reqHead, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	err = t.db.QueryRow(`SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob)
	if err == nil {
		return assembleRaw(reqHead, reqBody, reqBlob, reqLen), assembleRaw(respHead, respBody, respBlob, respLen), meta, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", ExchangeMeta{}, err
	}
	if strings.TrimSpace(meta.Path) == "" {
		return "", "", ExchangeMeta{}, fmt.Errorf("exchange %s 无正文记录", id)
	}
	if !filepath.IsLocal(meta.Path) {
		return "", "", ExchangeMeta{}, errors.New("旧流量路径无效")
	}
	rb, _ := os.ReadFile(filepath.Join(t.dir, meta.Path, "request.http"))
	pb, _ := os.ReadFile(filepath.Join(t.dir, meta.Path, "response.http"))
	return string(rb), string(pb), meta, nil
}

// BlobRangeScoped reads a byte range of a spilled blob after verifying under
// Traffic.wmu that at least one exchange referencing the blob belongs to scope.
// Returned BlobScopeInfo reports whether any in-scope exchange references the
// blob as a response body and whether any such response belongs to the current
// verification session.
func (t *Traffic) BlobRangeScoped(ctx context.Context, hash string, offset, length int64, scope EvidenceScope) (data []byte, total int64, info BlobScopeInfo, err error) {
	if t == nil {
		return nil, 0, BlobScopeInfo{}, errors.New("流量录制存储不可用")
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, BlobScopeInfo{}, err
	}
	hash = strings.ToLower(strings.TrimSpace(hash))
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, 0, BlobScopeInfo{}, err
	}
	rows, err := t.db.Query(`SELECT e.id,e.ts,e.host,COALESCE(e.sandbox_scope,''),COALESCE(e.sandbox_owner_id,''),COALESCE(e.session_id,''),COALESCE(e.intent_id,0),COALESCE(b.resp_blob,'')
FROM blob_refs r
JOIN exchanges e ON e.id=r.exchange_id
LEFT JOIN exchange_bodies b ON b.id=e.id
WHERE r.hash=?`, hash)
	if err != nil {
		return nil, 0, BlobScopeInfo{}, err
	}
	allowed := false
	for rows.Next() {
		var m ExchangeMeta
		var respBlob string
		if scanErr := rows.Scan(&m.ID, &m.TS, &m.Host, &m.SandboxScope, &m.SandboxOwnerID, &m.SessionID, &m.IntentID, &respBlob); scanErr != nil {
			rows.Close()
			return nil, 0, BlobScopeInfo{}, scanErr
		}
		if scope.allows(m) {
			allowed = true
			if strings.EqualFold(strings.TrimSpace(respBlob), hash) {
				info.IsResponse = true
				if scope.IsCurrentSessionCapture(m) {
					info.IsCurrentSessionResponse = true
				}
			}
		}
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		rows.Close()
		return nil, 0, BlobScopeInfo{}, rowsErr
	}
	rows.Close()
	if !allowed {
		return nil, 0, BlobScopeInfo{}, ErrTrafficScopeDenied
	}
	data, total, err = t.BlobRange(hash, offset, length)
	return data, total, info, err
}

func (t *Traffic) readEvidence(id string, scope *EvidenceScope, consume func(EvidenceExchange) error) error {
	e := EvidenceExchange{ID: id}
	var legacy string
	var meta ExchangeMeta
	if err := t.db.QueryRow(`SELECT ts,host,url,method,status,content_type,req_len,resp_len,path,COALESCE(sandbox_scope,''),COALESCE(sandbox_owner_id,''),COALESCE(intent_id,0) FROM exchanges WHERE id=?`, id).
		Scan(&e.TS, &meta.Host, &e.URL, &e.Method, &e.Status, &e.ContentType, &e.ReqLen, &e.RespLen, &legacy, &meta.SandboxScope, &meta.SandboxOwnerID, &meta.IntentID); err != nil {
		return err
	}
	meta.ID = id
	if scope != nil && !scope.allows(meta) {
		return ErrTrafficScopeDenied
	}
	var req, resp []byte
	var reqBlob, respBlob sql.NullString
	err := t.db.QueryRow(`SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&e.ReqHead, &req, &reqBlob, &e.RespHead, &resp, &respBlob)
	if errors.Is(err, sql.ErrNoRows) && legacy != "" {
		if !filepath.IsLocal(legacy) {
			return errors.New("旧流量路径无效")
		}
		r, err := os.Open(filepath.Join(t.dir, legacy, "request.http"))
		if err != nil {
			return err
		}
		defer r.Close()
		p, err := os.Open(filepath.Join(t.dir, legacy, "response.http"))
		if err != nil {
			return err
		}
		defer p.Close()
		e.ReqHead, e.Request, err = splitLegacyEvidence(r)
		if err != nil {
			return err
		}
		e.RespHead, e.Response, err = splitLegacyEvidence(p)
		if err != nil {
			return err
		}
		return consume(e)
	}
	if err != nil {
		return err
	}
	e.Request = bytes.NewReader(req)
	e.Response = bytes.NewReader(resp)
	if reqBlob.Valid && reqBlob.String != "" {
		f, _, err := t.Blob(reqBlob.String)
		if err != nil {
			return err
		}
		defer f.Close()
		e.Request = f
		e.ReqHash = reqBlob.String
	}
	if respBlob.Valid && respBlob.String != "" {
		f, _, err := t.Blob(respBlob.String)
		if err != nil {
			return err
		}
		defer f.Close()
		e.Response = f
		e.RespHash = respBlob.String
	}
	return consume(e)
}

func splitLegacyEvidence(r io.Reader) (string, io.Reader, error) {
	b := bufio.NewReader(r)
	var head strings.Builder
	for {
		line, err := b.ReadString('\n')
		if line == "\n" || line == "\r\n" {
			return head.String(), b, nil
		}
		head.WriteString(line)
		if head.Len() > 1<<20 {
			return "", nil, errors.New("旧流量报文头过大")
		}
		if errors.Is(err, io.EOF) {
			return head.String(), b, nil
		}
		if err != nil {
			return "", nil, err
		}
	}
}
