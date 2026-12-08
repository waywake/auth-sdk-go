package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Response bodies captured verbatim from the auth-server attendance handlers
// (internal/openapi/http), so decoding is checked against the real wire shape.
const (
	serverCheckinBody = `{"data":{"employees":[{"user_id":7,"coverage":"complete","complete_ranges":[{"from":"2026-12-01T00:00:00+08:00","to":"2027-01-01T00:00:00+08:00","synced_at":"2026-12-02T03:00:00Z"}],"synced_at":"2026-12-02T03:00:00Z","last_synced_at":"2026-12-02T03:00:00Z"},{"user_id":9,"coverage":"none","complete_ranges":[],"synced_at":null,"last_synced_at":null}],"records":[{"record_id":"ck_0123456789abcdef0123456789abcdef","user_id":7,"checkin_at":"2026-12-01T00:30:00Z","checkin_type":"上班打卡","category":"on_duty"}],"next_cursor":"cursor-2"},"request_id":"attendance-request"}`
	serverTripBody    = `{"data":{"employees":[{"user_id":7,"coverage":"complete","complete_ranges":[{"from":"2026-12-01T00:00:00+08:00","to":"2027-01-01T00:00:00+08:00","synced_at":"2026-12-02T03:00:00Z"}],"synced_at":"2026-12-02T03:00:00Z","last_synced_at":"2026-12-02T03:00:00Z"},{"user_id":9,"coverage":"none","complete_ranges":[],"synced_at":null,"last_synced_at":null}],"records":[{"approval_id":"202611200001","item_id":"0","user_id":7,"status":2,"precision":"hour","start_at":"2026-11-30T01:00:00Z","end_at":"2026-12-02T10:00:00Z","start_date":null,"start_half":null,"end_date":null,"end_half":null,"duration_seconds":205200,"submitted_at":"2026-11-20T02:00:00Z"},{"approval_id":"202611200002","item_id":"0","user_id":7,"status":2,"precision":"halfday","start_at":null,"end_at":null,"start_date":"2026-12-01","start_half":"pm","end_date":"2026-12-02","end_half":"am","duration_seconds":86400,"submitted_at":"2026-11-20T02:00:00Z"}],"next_cursor":null},"request_id":"attendance-request"}`
)

var cst = time.FixedZone("CST", 8*3600)

func december(ids ...int64) AttendanceQuery {
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, cst)
	return AttendanceQuery{UserIDs: ids, From: from, To: from.AddDate(0, 1, 0)}
}

func TestQueryAttendanceCheckinsDecodesServerShape(t *testing.T) {
	c, m := jsonMock(t, serverCheckinBody)
	query := december(7, 9, 7)
	query.Limit = 50
	response, err := c.QueryAttendanceCheckins(context.Background(), testMachineToken, query)
	if err != nil {
		t.Fatal(err)
	}
	request := m.only(t)
	if request.method != http.MethodPost || request.path != apiPath+"/attendance/checkins/query" || request.token != bearer(testMachineToken) || request.ctype != jsonContentType || len(request.query) != 0 {
		t.Fatalf("request=%+v", request)
	}
	var sent map[string]any
	if err := json.Unmarshal([]byte(request.body), &sent); err != nil || sent["from"] != "2026-12-01T00:00:00+08:00" || sent["to"] != "2027-01-01T00:00:00+08:00" || sent["limit"] != float64(50) {
		t.Fatalf("body=%s", request.body)
	}
	if _, present := sent["cursor"]; present {
		t.Fatal("empty cursor sent")
	}
	page := response.Data
	if response.RequestID != "attendance-request" || page.NextCursor == nil || *page.NextCursor != "cursor-2" || len(page.Employees) != 2 || len(page.Records) != 1 {
		t.Fatalf("page=%+v", page)
	}
	complete, none := page.Employees[0], page.Employees[1]
	if complete.Coverage != AttendanceCoverageComplete || len(complete.CompleteRanges) != 1 || complete.SyncedAt == nil || !complete.CompleteRanges[0].To.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, cst)) {
		t.Fatalf("complete=%+v", complete)
	}
	if none.Coverage != AttendanceCoverageNone || none.SyncedAt != nil || none.LastSyncedAt != nil || none.CompleteRanges == nil {
		t.Fatalf("none=%+v", none)
	}
	record := page.Records[0]
	if record.RecordID != "ck_0123456789abcdef0123456789abcdef" || record.CheckinType != "上班打卡" || record.Category != CheckinCategoryOnDuty || !record.CheckinAt.Equal(time.Date(2026, 12, 1, 8, 30, 0, 0, cst)) {
		t.Fatalf("record=%+v", record)
	}
}

func TestQueryAttendanceTripsKeepsPrecision(t *testing.T) {
	c, m := jsonMock(t, serverTripBody)
	response, err := c.QueryAttendanceTrips(context.Background(), testMachineToken, december(7, 9))
	if err != nil {
		t.Fatal(err)
	}
	if request := m.only(t); request.path != apiPath+"/attendance/trips/query" {
		t.Fatalf("request=%+v", request)
	}
	page := response.Data
	if page.NextCursor != nil || len(page.Records) != 2 {
		t.Fatalf("page=%+v", page)
	}
	hour, half := page.Records[0], page.Records[1]
	if hour.Precision != TripPrecisionHour || hour.StartAt == nil || hour.EndAt == nil || hour.StartDate != nil || hour.Status != TripStatusApproved || hour.DurationSeconds != 205200 {
		t.Fatalf("hour=%+v", hour)
	}
	if half.Precision != TripPrecisionHalfDay || half.StartAt != nil || half.EndAt != nil || *half.StartDate != "2026-12-01" || *half.StartHalf != TripHalfPM || *half.EndDate != "2026-12-02" || *half.EndHalf != TripHalfAM {
		t.Fatalf("half=%+v", half)
	}
}

func TestAttendanceQueriesValidateLocally(t *testing.T) {
	c, m := jsonMock(t, serverCheckinBody)
	base := december(7)
	many := make([]int64, MaxAttendanceEmployees+1)
	for i := range many {
		many[i] = int64(i + 1)
	}
	for name, mutate := range map[string]func(*AttendanceQuery){
		"no employees": func(q *AttendanceQuery) { q.UserIDs = nil },
		"too many":     func(q *AttendanceQuery) { q.UserIDs = many },
		"zero id":      func(q *AttendanceQuery) { q.UserIDs = []int64{0} },
		"large id":     func(q *AttendanceQuery) { q.UserIDs = []int64{1 << 32} },
		"no from":      func(q *AttendanceQuery) { q.From = time.Time{} },
		"inverted":     func(q *AttendanceQuery) { q.To = q.From },
		"too long":     func(q *AttendanceQuery) { q.To = q.From.Add(MaxAttendanceSpan + time.Second) },
		"limit":        func(q *AttendanceQuery) { q.Limit = MaxAttendanceLimit + 1 },
		"negative":     func(q *AttendanceQuery) { q.Limit = -1 },
		"cursor":       func(q *AttendanceQuery) { q.Cursor = strings.Repeat("c", 513) },
	} {
		q := base
		mutate(&q)
		if _, err := c.QueryAttendanceCheckins(context.Background(), testMachineToken, q); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("%s accepted: %v", name, err)
		}
		if _, err := c.QueryAttendanceTrips(context.Background(), testMachineToken, q); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("%s accepted for trips: %v", name, err)
		}
	}
	if len(m.requests()) != 0 {
		t.Fatal("invalid query reached the server")
	}
	exact := december(7, 9)
	exact.To = exact.From.Add(MaxAttendanceSpan)
	if _, err := c.QueryAttendanceCheckins(context.Background(), testMachineToken, exact); err != nil {
		t.Fatalf("62-day window rejected: %v", err)
	}
}

func TestAttendanceResponsesAreChecked(t *testing.T) {
	envelope := func(data string) string { return `{"data":` + data + `,"request_id":"r"}` }
	none := `{"user_id":7,"coverage":"none","complete_ranges":[],"synced_at":null,"last_synced_at":null}`
	for name, body := range map[string]string{
		"missing records":   envelope(`{"employees":[],"next_cursor":null}`),
		"missing employees": envelope(`{"records":[],"next_cursor":null}`),
		"unrequested":       envelope(`{"employees":[{"user_id":8,"coverage":"none","complete_ranges":[],"synced_at":null,"last_synced_at":null}],"records":[],"next_cursor":null}`),
		"duplicate":         envelope(`{"employees":[` + none + `,` + none + `],"records":[],"next_cursor":null}`),
		"unknown coverage":  envelope(`{"employees":[{"user_id":7,"coverage":"maybe","complete_ranges":[],"synced_at":null,"last_synced_at":null}],"records":[],"next_cursor":null}`),
		"complete no time":  envelope(`{"employees":[{"user_id":7,"coverage":"complete","complete_ranges":[],"synced_at":null,"last_synced_at":null}],"records":[],"next_cursor":null}`),
		"none with ranges":  envelope(`{"employees":[{"user_id":7,"coverage":"none","complete_ranges":[{"from":"2026-12-01T00:00:00Z","to":"2026-12-02T00:00:00Z","synced_at":"2026-12-02T00:00:00Z"}],"synced_at":null,"last_synced_at":null}],"records":[],"next_cursor":null}`),
		"null ranges":       envelope(`{"employees":[{"user_id":7,"coverage":"none","complete_ranges":null,"synced_at":null,"last_synced_at":null}],"records":[],"next_cursor":null}`),
		"foreign record":    envelope(`{"employees":[` + none + `],"records":[{"record_id":"ck_x","user_id":8,"checkin_at":"2026-12-01T01:00:00Z","checkin_type":"上班打卡","category":"on_duty"}],"next_cursor":null}`),
		"outside window":    envelope(`{"employees":[` + none + `],"records":[{"record_id":"ck_x","user_id":7,"checkin_at":"2027-01-01T01:00:00+08:00","checkin_type":"上班打卡","category":"on_duty"}],"next_cursor":null}`),
	} {
		c, _ := jsonMock(t, body)
		if _, err := c.QueryAttendanceCheckins(context.Background(), testMachineToken, december(7)); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	trip := func(fields string) string {
		return envelope(`{"employees":[` + none + `],"records":[{"approval_id":"1","item_id":"0","user_id":7,"status":2,` + fields + `,"duration_seconds":0,"submitted_at":"2026-11-20T02:00:00Z"}],"next_cursor":null}`)
	}
	for name, body := range map[string]string{
		"hour with dates":  trip(`"precision":"hour","start_at":"2026-12-01T01:00:00Z","end_at":"2026-12-01T02:00:00Z","start_date":"2026-12-01","start_half":null,"end_date":null,"end_half":null`),
		"hour inverted":    trip(`"precision":"hour","start_at":"2026-12-01T02:00:00Z","end_at":"2026-12-01T01:00:00Z","start_date":null,"start_half":null,"end_date":null,"end_half":null`),
		"halfday with hrs": trip(`"precision":"halfday","start_at":"2026-12-01T01:00:00Z","end_at":null,"start_date":"2026-12-01","start_half":"am","end_date":"2026-12-01","end_half":"pm"`),
		"halfday bad half": trip(`"precision":"halfday","start_at":null,"end_at":null,"start_date":"2026-12-01","start_half":"noon","end_date":"2026-12-01","end_half":"pm"`),
		"halfday bad date": trip(`"precision":"halfday","start_at":null,"end_at":null,"start_date":"2026-13-01","start_half":"am","end_date":"2026-12-01","end_half":"pm"`),
		"unknown":          trip(`"precision":"day","start_at":null,"end_at":null,"start_date":null,"start_half":null,"end_date":null,"end_half":null`),
	} {
		c, _ := jsonMock(t, body)
		if _, err := c.QueryAttendanceTrips(context.Background(), testMachineToken, december(7)); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	for _, body := range []string{envelope(`{"employees":[],"next_cursor":null}`), envelope(`{"records":[],"next_cursor":null}`)} {
		c, _ := jsonMock(t, body)
		if _, err := c.QueryAttendanceTrips(context.Background(), testMachineToken, december(7)); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("trip page accepted: %s", body)
		}
	}
}

func TestAttendanceErrorsKeepTheirCodes(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   ErrorCode
	}{{403, ErrorInsufficientScope}, {400, ErrorInvalidRequest}, {503, ErrorTemporarilyUnavailable}} {
		c, _ := errorMock(t, tc.status, tc.code)
		_, err := c.QueryAttendanceTrips(context.Background(), testMachineToken, december(7))
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Code != tc.code || apiErr.StatusCode != tc.status {
			t.Fatalf("%d: %v", tc.status, err)
		}
	}
}

const serverCorrectionBody = `{"data":{"employees":[{"user_id":7,"coverage":"complete","complete_ranges":[{"from":"2026-12-01T00:00:00+08:00","to":"2027-01-01T00:00:00+08:00","synced_at":"2026-12-02T03:00:00Z"}],"synced_at":"2026-12-02T03:00:00Z","last_synced_at":"2026-12-02T03:00:00Z"}],"records":[{"approval_id":"202612020001","item_id":"punch-1","user_id":7,"status":2,"punch_at":"2026-12-01T01:00:00Z","punch_date":"2026-12-01","punch_state":"上班-未打卡","submitted_at":"2026-12-02T02:00:00Z"},{"approval_id":"202612020002","item_id":"punch-1","user_id":7,"status":3,"punch_at":"2026-12-01T10:00:00Z","punch_date":null,"punch_state":"下班-未打卡","submitted_at":"2026-12-02T02:00:00Z"}],"next_cursor":null},"request_id":"attendance-request"}`

func TestOvertimeAndOutingsShareTheTripShape(t *testing.T) {
	for path, query := range map[string]func(*Client) (*AttendanceTripPageResponse, error){
		"/attendance/overtime/query": func(c *Client) (*AttendanceTripPageResponse, error) {
			return c.QueryAttendanceOvertime(context.Background(), testMachineToken, december(7, 9))
		},
		"/attendance/outings/query": func(c *Client) (*AttendanceTripPageResponse, error) {
			return c.QueryAttendanceOutings(context.Background(), testMachineToken, december(7, 9))
		},
	} {
		c, m := jsonMock(t, serverTripBody)
		response, err := query(c)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if request := m.only(t); request.method != http.MethodPost || request.path != apiPath+path || request.token != bearer(testMachineToken) {
			t.Fatalf("request=%+v", request)
		}
		if len(response.Data.Records) != 2 || response.Data.Records[1].Precision != TripPrecisionHalfDay {
			t.Fatalf("%s page=%+v", path, response.Data)
		}
		bad, _ := jsonMock(t, `{"data":{"employees":[],"records":[{"approval_id":"1","item_id":"0","user_id":7,"status":2,"precision":"day","start_at":null,"end_at":null,"start_date":null,"start_half":null,"end_date":null,"end_half":null,"duration_seconds":0,"submitted_at":"2026-11-20T02:00:00Z"}],"next_cursor":null},"request_id":"r"}`)
		if _, err := query(bad); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("%s accepted an unknown precision: %v", path, err)
		}
	}
}

func TestQueryAttendanceCorrectionsDecodesServerShape(t *testing.T) {
	c, m := jsonMock(t, serverCorrectionBody)
	response, err := c.QueryAttendanceCorrections(context.Background(), testMachineToken, december(7))
	if err != nil {
		t.Fatal(err)
	}
	if request := m.only(t); request.method != http.MethodPost || request.path != apiPath+"/attendance/corrections/query" || request.ctype != jsonContentType {
		t.Fatalf("request=%+v", request)
	}
	page := response.Data
	if len(page.Employees) != 1 || len(page.Records) != 2 || page.NextCursor != nil {
		t.Fatalf("page=%+v", page)
	}
	approved, rejected := page.Records[0], page.Records[1]
	if approved.Status != TripStatusApproved || !approved.PunchAt.Equal(time.Date(2026, 12, 1, 9, 0, 0, 0, cst)) || approved.PunchDate == nil ||
		*approved.PunchDate != "2026-12-01" || approved.PunchState != "上班-未打卡" || approved.ItemID != "punch-1" {
		t.Fatalf("approved=%+v", approved)
	}
	if rejected.Status != TripStatusRejected || rejected.PunchDate != nil {
		t.Fatalf("rejected=%+v", rejected)
	}
	if _, err := c.QueryAttendanceCorrections(context.Background(), testMachineToken, AttendanceQuery{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatal("invalid correction query accepted")
	}
}

func TestAttendanceCorrectionResponsesAreChecked(t *testing.T) {
	envelope := func(data string) string { return `{"data":` + data + `,"request_id":"r"}` }
	none := `{"user_id":7,"coverage":"none","complete_ranges":[],"synced_at":null,"last_synced_at":null}`
	record := func(fields string) string {
		return envelope(`{"employees":[` + none + `],"records":[{"approval_id":"1","item_id":"p","status":2,"submitted_at":"2026-12-02T02:00:00Z",` + fields + `}],"next_cursor":null}`)
	}
	for name, body := range map[string]string{
		"missing records":  envelope(`{"employees":[],"next_cursor":null}`),
		"bad coverage":     envelope(`{"employees":[{"user_id":8,"coverage":"none","complete_ranges":[],"synced_at":null,"last_synced_at":null}],"records":[],"next_cursor":null}`),
		"foreign employee": record(`"user_id":8,"punch_at":"2026-12-01T01:00:00Z","punch_date":null,"punch_state":"上班-未打卡"`),
		"no state":         record(`"user_id":7,"punch_at":"2026-12-01T01:00:00Z","punch_date":null,"punch_state":""`),
		"no punch":         record(`"user_id":7,"punch_date":null,"punch_state":"上班-未打卡"`),
		"bad date":         record(`"user_id":7,"punch_at":"2026-12-01T01:00:00Z","punch_date":"2026-02-30","punch_state":"上班-未打卡"`),
		"before window":    record(`"user_id":7,"punch_at":"2026-11-30T15:59:59Z","punch_date":null,"punch_state":"上班-未打卡"`),
		"at window end":    record(`"user_id":7,"punch_at":"2027-01-01T00:00:00+08:00","punch_date":null,"punch_state":"下班-未打卡"`),
	} {
		c, _ := jsonMock(t, body)
		if _, err := c.QueryAttendanceCorrections(context.Background(), testMachineToken, december(7)); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	c, _ := errorMock(t, 503, ErrorTemporarilyUnavailable)
	var apiErr *APIError
	if _, err := c.QueryAttendanceCorrections(context.Background(), testMachineToken, december(7)); !errors.As(err, &apiErr) || apiErr.Code != ErrorTemporarilyUnavailable {
		t.Fatalf("err=%v", err)
	}
}
