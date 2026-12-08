package auth

import (
	"context"
	"net/http"
	"slices"
	"time"
)

// QueryAttendanceCheckins reads actual punches within [From, To)
// (attendance:checkins:read). The scope is independent: directory:read,
// leave:read and attendance:trips:read do not imply it. Check each employee's
// Coverage before treating missing punches as absence.
func (c *Client) QueryAttendanceCheckins(ctx context.Context, machineToken string, query AttendanceQuery) (*AttendanceCheckinPageResponse, error) {
	body, ids, err := attendanceBody(query)
	if err != nil {
		return nil, err
	}
	response, err := readResource[AttendanceCheckinPage](ctx, c, request{
		method: http.MethodPost, path: "/attendance/checkins/query",
		contentType: jsonContentType, body: body,
		cred: credentialMachineToken, token: machineToken,
	})
	if err != nil {
		return nil, err
	}
	page := response.Data
	if page.Records == nil {
		return nil, invalidResponse("missing attendance records")
	}
	if err := checkAttendanceCoverage(page.Employees, ids); err != nil {
		return nil, err
	}
	for _, r := range page.Records {
		if r.RecordID == "" || r.CheckinType == "" || r.Category == "" || r.CheckinAt.IsZero() || !slices.Contains(ids, r.UserID) {
			return nil, invalidResponse("invalid or unrequested checkin record")
		}
		if r.CheckinAt.Before(query.From) || !r.CheckinAt.Before(query.To) {
			return nil, invalidResponse("checkin record outside the requested window")
		}
	}
	return response, nil
}

// QueryAttendanceTrips reads business trips intersecting [From, To)
// (attendance:trips:read), including rejected, withdrawn and revoked ones;
// only TripStatusApproved is effective. Trips are selected by interval
// intersection, so a trip submitted in an earlier month is returned when it
// runs into the window.
func (c *Client) QueryAttendanceTrips(ctx context.Context, machineToken string, query AttendanceQuery) (*AttendanceTripPageResponse, error) {
	return c.queryAttendanceIntervals(ctx, machineToken, "/attendance/trips/query", query)
}

// QueryAttendanceOvertime reads overtime approvals intersecting [From, To)
// (attendance:overtime:read). Records have the trip shape and selection, with
// their own coverage; only TripStatusApproved is effective.
func (c *Client) QueryAttendanceOvertime(ctx context.Context, machineToken string, query AttendanceQuery) (*AttendanceTripPageResponse, error) {
	return c.queryAttendanceIntervals(ctx, machineToken, "/attendance/overtime/query", query)
}

// QueryAttendanceOutings reads outing (外出) approvals intersecting [From, To)
// (attendance:outings:read). Records have the trip shape and selection, with
// their own coverage; only TripStatusApproved is effective.
func (c *Client) QueryAttendanceOutings(ctx context.Context, machineToken string, query AttendanceQuery) (*AttendanceTripPageResponse, error) {
	return c.queryAttendanceIntervals(ctx, machineToken, "/attendance/outings/query", query)
}

// QueryAttendanceCorrections reads punch-correction (补卡) approvals whose
// corrected punch lies in [From, To) (attendance:corrections:read), including
// rejected, withdrawn and revoked ones. An approved correction also reaches
// QueryAttendanceCheckins once WeCom records the punch; this reads the
// approval itself.
func (c *Client) QueryAttendanceCorrections(ctx context.Context, machineToken string, query AttendanceQuery) (*AttendanceCorrectionPageResponse, error) {
	body, ids, err := attendanceBody(query)
	if err != nil {
		return nil, err
	}
	response, err := readResource[AttendanceCorrectionPage](ctx, c, request{
		method: http.MethodPost, path: "/attendance/corrections/query",
		contentType: jsonContentType, body: body,
		cred: credentialMachineToken, token: machineToken,
	})
	if err != nil {
		return nil, err
	}
	page := response.Data
	if page.Records == nil {
		return nil, invalidResponse("missing attendance records")
	}
	if err := checkAttendanceCoverage(page.Employees, ids); err != nil {
		return nil, err
	}
	for _, r := range page.Records {
		if r.ApprovalID == "" || r.ItemID == "" || r.PunchState == "" || r.PunchAt.IsZero() || r.SubmittedAt.IsZero() ||
			!slices.Contains(ids, r.UserID) || (r.PunchDate != nil && !validDate(r.PunchDate)) {
			return nil, invalidResponse("invalid or unrequested correction record")
		}
		if r.PunchAt.Before(query.From) || !r.PunchAt.Before(query.To) {
			return nil, invalidResponse("correction record outside the requested window")
		}
	}
	return response, nil
}

func (c *Client) queryAttendanceIntervals(ctx context.Context, machineToken, path string, query AttendanceQuery) (*AttendanceTripPageResponse, error) {
	body, ids, err := attendanceBody(query)
	if err != nil {
		return nil, err
	}
	response, err := readResource[AttendanceTripPage](ctx, c, request{
		method: http.MethodPost, path: path,
		contentType: jsonContentType, body: body,
		cred: credentialMachineToken, token: machineToken,
	})
	if err != nil {
		return nil, err
	}
	page := response.Data
	if page.Records == nil {
		return nil, invalidResponse("missing attendance records")
	}
	if err := checkAttendanceCoverage(page.Employees, ids); err != nil {
		return nil, err
	}
	for _, t := range page.Records {
		if t.ApprovalID == "" || t.ItemID == "" || t.SubmittedAt.IsZero() || !slices.Contains(ids, t.UserID) {
			return nil, invalidResponse("invalid or unrequested trip record")
		}
		hour := t.StartAt != nil && t.EndAt != nil && t.StartDate == nil && t.StartHalf == nil && t.EndDate == nil && t.EndHalf == nil
		halfDay := t.StartAt == nil && t.EndAt == nil && validHalf(t.StartHalf) && validHalf(t.EndHalf) && validDate(t.StartDate) && validDate(t.EndDate)
		if (t.Precision == TripPrecisionHour && !hour) || (t.Precision == TripPrecisionHalfDay && !halfDay) ||
			(t.Precision != TripPrecisionHour && t.Precision != TripPrecisionHalfDay) || (hour && !t.EndAt.After(*t.StartAt)) {
			return nil, invalidResponse("trip precision fields are inconsistent")
		}
	}
	return response, nil
}

func validHalf(v *string) bool { return v != nil && (*v == TripHalfAM || *v == TripHalfPM) }

func validDate(v *string) bool {
	if v == nil {
		return false
	}
	parsed, err := time.Parse(time.DateOnly, *v)
	return err == nil && parsed.Format(time.DateOnly) == *v
}

func attendanceBody(q AttendanceQuery) (string, []int64, error) {
	if len(q.UserIDs) == 0 || len(q.UserIDs) > MaxAttendanceEmployees {
		return "", nil, invalid("UserIDs", "must contain one to 100 employee IDs")
	}
	ids := make([]int64, 0, len(q.UserIDs))
	for _, id := range q.UserIDs {
		if id <= 0 || id > 1<<32-1 {
			return "", nil, invalid("UserIDs", "must be between 1 and 4294967295")
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if q.From.IsZero() || !q.To.After(q.From) {
		return "", nil, invalid("To", "must be after From")
	}
	if q.To.Sub(q.From) > MaxAttendanceSpan {
		return "", nil, invalid("To", "window must not exceed 62 days")
	}
	if q.Limit < 0 || q.Limit > MaxAttendanceLimit {
		return "", nil, invalid("Limit", "must be between 0 and 1000")
	}
	if len(q.Cursor) > 512 {
		return "", nil, invalid("Cursor", "must not exceed 512 bytes")
	}
	payload := struct {
		UserIDs []int64 `json:"user_ids"`
		From    string  `json:"from"`
		To      string  `json:"to"`
		Limit   int     `json:"limit,omitempty"`
		Cursor  string  `json:"cursor,omitempty"`
	}{q.UserIDs, q.From.Format(time.RFC3339Nano), q.To.Format(time.RFC3339Nano), q.Limit, q.Cursor}
	body, err := jsonBody(payload)
	return body, ids, err
}

// checkAttendanceCoverage requires one coverage entry per visible requested
// employee, in request order, with consistent completeness fields.
func checkAttendanceCoverage(items []AttendanceCoverage, ids []int64) error {
	if items == nil || len(items) > len(ids) {
		return invalidResponse("missing or oversized attendance coverage")
	}
	next := 0
	for _, item := range items {
		position := slices.Index(ids[next:], item.UserID)
		if position < 0 {
			return invalidResponse("attendance coverage is unrequested or out of order")
		}
		next += position + 1
		if item.CompleteRanges == nil {
			return invalidResponse("missing attendance complete ranges")
		}
		switch item.Coverage {
		case AttendanceCoverageComplete, AttendanceCoveragePartial:
			if len(item.CompleteRanges) == 0 || item.SyncedAt == nil || item.LastSyncedAt == nil {
				return invalidResponse("covered attendance lacks ranges or synchronization time")
			}
		case AttendanceCoverageNone:
			if len(item.CompleteRanges) != 0 || item.SyncedAt != nil {
				return invalidResponse("uncovered attendance carries ranges")
			}
		default:
			return invalidResponse("unknown attendance coverage")
		}
	}
	return nil
}
