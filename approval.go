package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type ApprovalStatus string

const (
	ApprovalSubmitting           ApprovalStatus = "submitting"
	ApprovalUnknownSubmission    ApprovalStatus = "unknown_submission"
	ApprovalSubmitFailed         ApprovalStatus = "submit_failed"
	ApprovalPending              ApprovalStatus = "pending"
	ApprovalApproved             ApprovalStatus = "approved"
	ApprovalRejected             ApprovalStatus = "rejected"
	ApprovalRevoked              ApprovalStatus = "revoked"
	ApprovalRevokedAfterApproval ApprovalStatus = "revoked_after_approval"
	ApprovalDeleted              ApprovalStatus = "deleted"
)

type ApprovalDecision struct {
	Status          ApprovalStatus `json:"status"`
	Version         int64          `json:"version"`
	DecidedByUserID *int64         `json:"decided_by_user_id"`
	DecidedAt       *time.Time     `json:"decided_at"`
	Comment         string         `json:"comment"`
}

type ApprovalReceipt struct {
	ID          int64  `json:"id"`
	BusinessRef string `json:"business_ref"`
}

type ApprovalSnapshot struct {
	ApprovalReceipt
	TemplateKey     string            `json:"template_key"`
	ApplicantUserID int64             `json:"applicant_user_id"`
	Status          ApprovalStatus    `json:"status"`
	Version         int64             `json:"version"`
	ProviderSpNo    *string           `json:"provider_sp_no"`
	SubmittedAt     time.Time         `json:"submitted_at"`
	StatusChangedAt time.Time         `json:"status_changed_at"`
	SyncedAt        *time.Time        `json:"synced_at"`
	Decision        *ApprovalDecision `json:"decision"`
}

type ApprovalFields map[string]ApprovalValue
type ApprovalValue interface{ approvalValue() }
type ApprovalText string
type approvalList []string
type approvalRows []ApprovalFields

func (ApprovalText) approvalValue()                      {}
func (approvalList) approvalValue()                      {}
func (approvalRows) approvalValue()                      {}
func ApprovalOptions(options ...string) ApprovalValue    { return approvalList(options) }
func ApprovalFiles(ids ...string) ApprovalValue          { return approvalList(ids) }
func ApprovalTable(rows ...ApprovalFields) ApprovalValue { return approvalRows(rows) }

type CreateApprovalRequest struct {
	TemplateKey     string         `json:"template_key"`
	BusinessRef     string         `json:"business_ref"`
	ApplicantUserID int64          `json:"applicant_user_id"`
	Fields          ApprovalFields `json:"fields"`
}
type CreateApprovalResponse struct {
	Response[ApprovalReceipt]
	HTTPStatus int `json:"-"`
}

type ApprovalTemplate struct {
	TemplateKey string `json:"template_key"`
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
}
type ApprovalTemplateDetail struct {
	ApprovalTemplate
	Controls []ApprovalControl `json:"controls"`
}
type ApprovalControl struct {
	Title    string            `json:"title"`
	Type     string            `json:"type"`
	Required bool              `json:"required"`
	Options  []string          `json:"options,omitempty"`
	Children []ApprovalControl `json:"children,omitempty"`
}

type ApprovalAttachment struct {
	ID        string    `json:"id"`
	Filename  string    `json:"filename"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	ExpiresAt time.Time `json:"expires_at"`
}

var approvalTemplateKey = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

func validBusinessRef(ref string) bool {
	if len(ref) == 0 || len(ref) > 128 {
		return false
	}
	for _, r := range ref {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

func (c *Client) ListApprovalTemplates(ctx context.Context, machineToken string) (*Response[[]ApprovalTemplate], error) {
	return readResource[[]ApprovalTemplate](ctx, c, request{method: http.MethodGet, path: "/approval/templates", cred: credentialMachineToken, token: machineToken})
}
func (c *Client) GetApprovalTemplate(ctx context.Context, machineToken, key string) (*Response[ApprovalTemplateDetail], error) {
	if !approvalTemplateKey.MatchString(key) {
		return nil, invalid("template_key", "invalid template key")
	}
	return readResource[ApprovalTemplateDetail](ctx, c, request{method: http.MethodGet, path: "/approval/templates/" + key, cred: credentialMachineToken, token: machineToken})
}
func (c *Client) CreateApproval(ctx context.Context, machineToken string, input CreateApprovalRequest) (*CreateApprovalResponse, error) {
	if !approvalTemplateKey.MatchString(input.TemplateKey) || !validBusinessRef(input.BusinessRef) || input.ApplicantUserID <= 0 || input.Fields == nil {
		return nil, invalid("approval", "invalid submission")
	}
	body, err := jsonBody(input)
	if err != nil {
		return nil, err
	}
	var status int
	response, err := readResource[ApprovalReceipt](ctx, c, request{method: http.MethodPost, path: "/approvals", cred: credentialMachineToken, token: machineToken, body: body, contentType: jsonContentType, approvalStatus: &status})
	if err != nil {
		return nil, err
	}
	if response.Data.ID <= 0 || response.Data.BusinessRef != input.BusinessRef {
		return nil, invalidResponse("invalid approval receipt")
	}
	return &CreateApprovalResponse{Response: *response, HTTPStatus: status}, nil
}
func (c *Client) GetApproval(ctx context.Context, machineToken string, id int64) (*Response[ApprovalSnapshot], error) {
	if err := validID("approval id", id); err != nil {
		return nil, err
	}
	return c.approvalSnapshot(ctx, machineToken, id, "")
}
func (c *Client) FindApprovalByBusinessRef(ctx context.Context, machineToken, ref string) (*Response[ApprovalSnapshot], error) {
	if !validBusinessRef(ref) {
		return nil, invalid("business_ref", "invalid business reference")
	}
	return c.approvalSnapshot(ctx, machineToken, 0, ref)
}

func (c *Client) approvalSnapshot(ctx context.Context, token string, id int64, ref string) (*Response[ApprovalSnapshot], error) {
	req := request{method: http.MethodGet, path: "/approvals", cred: credentialMachineToken, token: token}
	if id != 0 {
		req.path += "/" + strconv.FormatInt(id, 10)
	} else {
		req.query = url.Values{"business_ref": {ref}}
	}
	response, err := readResource[ApprovalSnapshot](ctx, c, req)
	if err != nil {
		return nil, err
	}
	a := response.Data
	if a.ID <= 0 || (id != 0 && a.ID != id) || !validBusinessRef(a.BusinessRef) || (ref != "" && a.BusinessRef != ref) || a.Version < 1 || !approvalTemplateKey.MatchString(a.TemplateKey) || a.ApplicantUserID < 1 || a.Status == "" || a.SubmittedAt.IsZero() || a.StatusChangedAt.IsZero() {
		return nil, invalidResponse("invalid approval snapshot")
	}
	if d := a.Decision; d != nil && (d.Version < 2 || d.Version > a.Version || (d.Status != ApprovalApproved && d.Status != ApprovalRejected) || (d.DecidedByUserID != nil && *d.DecidedByUserID <= 0)) {
		return nil, invalidResponse("invalid approval decision")
	}
	return response, nil
}
func (c *Client) UploadApprovalAttachment(ctx context.Context, machineToken, filename string, file io.Reader) (*Response[ApprovalAttachment], error) {
	if ctx == nil || !validCredential(machineToken, machineTokenPrefix) {
		return nil, invalid("attachment", "missing context or machine credential")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if file == nil || filename == "" || utf8.RuneCountInString(filename) > 128 || strings.IndexFunc(filename, unicode.IsControl) >= 0 || strings.ContainsAny(filename, "/\\") {
		return nil, invalid("attachment", "invalid file or filename")
	}
	const maxSize = 20 << 20
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", filename)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(part, hash), io.LimitReader(file, maxSize+1))
	if err != nil {
		return nil, err
	}
	if size == 0 || size > maxSize {
		return nil, invalid("attachment", "must contain 1 byte to 20 MiB")
	}
	if err = writer.Close(); err != nil {
		return nil, err
	}
	response, err := readResource[ApprovalAttachment](ctx, c, request{method: http.MethodPost, path: "/approval/attachments", cred: credentialMachineToken, token: machineToken, bodyReader: bytes.NewReader(body.Bytes()), contentType: writer.FormDataContentType()})
	if err != nil {
		return nil, err
	}
	receipt := response.Data
	if receipt.ID == "" || receipt.Filename != filename || receipt.Size != size || receipt.SHA256 != hex.EncodeToString(hash.Sum(nil)) || receipt.ExpiresAt.IsZero() {
		return nil, invalidResponse("invalid attachment receipt")
	}
	return response, nil
}

// ApprovalStatusChangedPayload decodes data directly from a raw event without
// passing its identifiers through a floating-point representation.
type ApprovalStatusChangedPayload struct {
	ApprovalID      int64          `json:"approval_id"`
	Version         int64          `json:"version"`
	BusinessRef     string         `json:"business_ref"`
	TemplateKey     string         `json:"template_key"`
	PreviousStatus  ApprovalStatus `json:"previous_status"`
	Status          ApprovalStatus `json:"status"`
	StatusChangedAt time.Time      `json:"status_changed_at"`
}

const EventApprovalStatusChanged EventType = "approval.status_changed"

// UnmarshalJSON retains the exact approval identifier and version when a
// change notification is decoded through PullEvents or from a signed webhook.
// Existing event types keep their original Data representation.
func (e *Event) UnmarshalJSON(data []byte) error {
	type plain Event
	var wire struct {
		plain
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if len(wire.Data) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(wire.Data))
		if wire.Type == EventApprovalStatusChanged {
			decoder.UseNumber()
		}
		if err := decoder.Decode(&wire.plain.Data); err != nil {
			return err
		}
	}
	*e = Event(wire.plain)
	return nil
}

// ApprovalStatusChanged returns the typed notification for this application.
func (e Event) ApprovalStatusChanged() (*ApprovalStatusChangedPayload, error) {
	if e.Type != EventApprovalStatusChanged || e.Subject != EventSubjectApp || e.SubjectID <= 0 {
		return nil, invalidResponse("expected an application approval event")
	}
	data, err := json.Marshal(e.Data)
	var p ApprovalStatusChangedPayload
	if err != nil || json.Unmarshal(data, &p) != nil || p.ApprovalID <= 0 || p.Version < 2 || !validBusinessRef(p.BusinessRef) || !approvalTemplateKey.MatchString(p.TemplateKey) || p.StatusChangedAt.IsZero() || p.Status == "" || p.PreviousStatus == "" {
		return nil, invalidResponse("invalid approval change")
	}
	return &p, nil
}
