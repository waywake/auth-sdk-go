package auth

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"strings"
	"testing"
)

func TestApprovalReceipts(t *testing.T) {
	for _, status := range []int{200, 201, 202} {
		c, m := newMock(t, func(mockRequest) (int, string) {
			return status, `{"data":{"id":9,"business_ref":"biz"},"request_id":"r"}`
		})
		input := CreateApprovalRequest{TemplateKey: "brand", BusinessRef: "biz", ApplicantUserID: 7, Fields: ApprovalFields{"名": ApprovalText("样本"), "选": ApprovalOptions("a"), "行": ApprovalTable(ApprovalFields{"件": ApprovalFiles("att")})}}
		out, err := c.CreateApproval(context.Background(), testMachineToken, input)
		if err != nil || out.HTTPStatus != status || out.Data.ID != 9 {
			t.Fatal(out, err)
		}
		r := m.only(t)
		if r.method != "POST" || r.path != apiPath+"/approvals" || r.token != bearer(testMachineToken) || !strings.Contains(r.body, `"行":[{"件":["att"]}]`) {
			t.Fatal(r)
		}
	}
}
func TestApprovalReadsAndFile(t *testing.T) {
	ctx := context.Background()
	c, m := jsonMock(t, `{"data":{"id":9,"business_ref":"a&b","template_key":"brand","applicant_user_id":7,"submitted_at":"2026-12-01T00:00:00Z","status_changed_at":"2026-12-01T00:00:00Z","version":3,"status":"future","decision":null},"request_id":"r"}`)
	out, err := c.GetApproval(ctx, testMachineToken, 9)
	if err != nil || out.Data.Status != "future" || out.Data.Decision != nil || m.only(t).path != apiPath+"/approvals/9" {
		t.Fatal(out, err)
	}
	_, err = c.FindApprovalByBusinessRef(ctx, testMachineToken, "a&b")
	if err != nil || m.requests()[1].query.Get("business_ref") != "a&b" {
		t.Fatal(err)
	}
	c, m = jsonMock(t, `{"data":[],"request_id":"r"}`)
	if _, err = c.ListApprovalTemplates(ctx, testMachineToken); err != nil || m.only(t).path != apiPath+"/approval/templates" {
		t.Fatal(err)
	}
	c, m = jsonMock(t, `{"data":{"template_key":"brand"},"request_id":"r"}`)
	if _, err = c.GetApprovalTemplate(ctx, testMachineToken, "brand"); err != nil || m.only(t).path != apiPath+"/approval/templates/brand" {
		t.Fatal(err)
	}
	c, m = jsonMock(t, `{"data":{"id":"att","filename":"样本.pdf","size":3,"sha256":"1d393b0081b632c54654eb08c345ff76b92ae4efe0768b4c0f64b9ebbe920492","expires_at":"2026-12-03T00:00:00Z"},"request_id":"r"}`)
	if _, err = c.UploadApprovalAttachment(ctx, testMachineToken, "样本.pdf", strings.NewReader("PDF")); err != nil {
		t.Fatal(err)
	}
	r := m.only(t)
	_, params, _ := mime.ParseMediaType(r.ctype)
	reader := multipart.NewReader(strings.NewReader(r.body), params["boundary"])
	p, err := reader.NextPart()
	if err != nil || p.FormName() != "file" || p.FileName() != "样本.pdf" || r.path != apiPath+"/approval/attachments" {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(p)
	if string(data) != "PDF" {
		t.Fatal(string(data))
	}
}
func TestApprovalChangeIntegerPrecision(t *testing.T) {
	var event Event
	err := json.Unmarshal([]byte(`{"type":"approval.status_changed","subject":"app","subject_id":23,"data":{"approval_id":9007199254740993,"version":9007199254740995,"template_key":"key","business_ref":"biz","status":"approved","previous_status":"pending","status_changed_at":"2026-12-01T10:20:30Z"}}`), &event)
	if err != nil {
		t.Fatal(err)
	}
	p, err := event.ApprovalStatusChanged()
	if err != nil || p.ApprovalID != 9007199254740993 || p.Version != 9007199254740995 {
		t.Fatal(p, err)
	}
}

func TestApprovalValidationAndRecovery(t *testing.T) {
	ctx := context.Background()
	c, m := errorMock(t, 503, ErrorTemporarilyUnavailable)
	input := CreateApprovalRequest{TemplateKey: "brand", BusinessRef: "brand-1", ApplicantUserID: 7, Fields: ApprovalFields{}}
	if _, err := c.CreateApproval(ctx, testMachineToken, input); err == nil || len(m.requests()) != 1 {
		t.Fatal("submit retried or accepted unavailable response", err)
	}
	input.BusinessRef = "bad\x00key"
	if _, err := c.CreateApproval(ctx, testMachineToken, input); err == nil {
		t.Fatal("invalid business ref")
	}
	if _, err := c.GetApprovalTemplate(ctx, testMachineToken, "../key"); err == nil {
		t.Fatal("invalid template key")
	}
	if _, err := c.GetApproval(ctx, testMachineToken, 0); err == nil {
		t.Fatal("invalid id")
	}
	if _, err := c.UploadApprovalAttachment(ctx, testMachineToken, "../file", strings.NewReader("data")); err == nil {
		t.Fatal("accepted path in filename")
	}
	if _, err := c.UploadApprovalAttachment(ctx, testMachineToken, "file", nil); err == nil {
		t.Fatal("accepted missing file")
	}
	if len(m.requests()) != 1 {
		t.Fatal("invalid inputs reached network")
	}
}
