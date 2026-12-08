package auth

import "time"

// Attendance query limits enforced by the server and checked locally.
const (
	// MaxAttendanceEmployees is the largest UserIDs batch of one query.
	MaxAttendanceEmployees = 100
	// MaxAttendanceSpan is the longest [From, To) window of one query.
	MaxAttendanceSpan = 62 * 24 * time.Hour
	// MaxAttendanceLimit is the largest page size; zero asks for the server
	// default of DefaultAttendanceLimit.
	MaxAttendanceLimit     = 1000
	DefaultAttendanceLimit = 200
)

// AttendanceQuery reads one kind of attendance facts for up to
// MaxAttendanceEmployees employees within the half-open window [From, To).
// From and To are sent as RFC 3339 instants with their offsets. To read the
// next page, repeat the identical UserIDs, From and To with Cursor set to the
// previous page's NextCursor; any other change invalidates the cursor.
type AttendanceQuery struct {
	UserIDs []int64
	From    time.Time
	To      time.Time
	Limit   int
	Cursor  string
}

// AttendanceCoverageState tells whether an empty result is a fact.
type AttendanceCoverageState string

const (
	// AttendanceCoverageComplete: the whole window is completely synchronized;
	// no record means there is none.
	AttendanceCoverageComplete AttendanceCoverageState = "complete"
	// AttendanceCoveragePartial: only CompleteRanges are complete; absence of
	// records outside them proves nothing.
	AttendanceCoveragePartial AttendanceCoverageState = "partial"
	// AttendanceCoverageNone: nothing in the window is completely synchronized
	// (never synchronized, failed, or blocked by a diagnostic).
	AttendanceCoverageNone AttendanceCoverageState = "none"
)

// AttendanceRange is one completely synchronized part of the window. SyncedAt
// is the oldest synchronization among its days.
type AttendanceRange struct {
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	SyncedAt time.Time `json:"synced_at"`
}

// AttendanceCoverage is one visible requested employee's completeness for the
// whole window; it is repeated on every page. Requested employees outside the
// application's directory range are omitted, exactly like unknown IDs.
// SyncedAt is the oldest synchronization of the covered part (nil when none is
// covered); LastSyncedAt is the most recent successful synchronization of this
// fact for the employee on any day (nil when never synchronized).
type AttendanceCoverage struct {
	UserID         int64                   `json:"user_id"`
	Coverage       AttendanceCoverageState `json:"coverage"`
	CompleteRanges []AttendanceRange       `json:"complete_ranges"`
	SyncedAt       *time.Time              `json:"synced_at"`
	LastSyncedAt   *time.Time              `json:"last_synced_at"`
}

// Checkin categories normalize CheckinType, which is kept verbatim.
const (
	CheckinCategoryOnDuty  = "on_duty"
	CheckinCategoryOffDuty = "off_duty"
	CheckinCategoryOutside = "outside"
	CheckinCategoryRecord  = "record"
	CheckinCategoryOther   = "other"
)

// AttendanceCheckin is one actual WeCom punch. RecordID is stable across
// synchronizations and derived from (UserID, CheckinAt second, CheckinType):
// re-reading never creates a new ID, and different punches never share one.
type AttendanceCheckin struct {
	RecordID    string    `json:"record_id"`
	UserID      int64     `json:"user_id"`
	CheckinAt   time.Time `json:"checkin_at"`
	CheckinType string    `json:"checkin_type"`
	Category    string    `json:"category"`
}

// Trip precision and halves as WeCom recorded them.
const (
	TripPrecisionHour    = "hour"
	TripPrecisionHalfDay = "halfday"
	TripHalfAM           = "am"
	TripHalfPM           = "pm"
)

// WeCom approval statuses published verbatim. Only TripStatusApproved is an
// effective trip; the others let consumers observe rejections, withdrawals and
// revocations after approval.
const (
	TripStatusPending   = 1
	TripStatusApproved  = 2
	TripStatusRejected  = 3
	TripStatusCancelled = 4
	TripStatusRevoked   = 6
	TripStatusDeleted   = 7
	TripStatusPaid      = 10
)

// AttendanceTrip is one business-trip, overtime or outing component of one applicant of one
// approval. For hour precision StartAt/EndAt are the upstream instants of
// [StartAt, EndAt) and the date fields are nil. For half-day precision only
// StartDate/StartHalf and EndDate/EndHalf (inclusive) are set; no hour-level
// time is fabricated.
type AttendanceTrip struct {
	ApprovalID      string     `json:"approval_id"`
	ItemID          string     `json:"item_id"`
	UserID          int64      `json:"user_id"`
	Status          int        `json:"status"`
	Precision       string     `json:"precision"`
	StartAt         *time.Time `json:"start_at"`
	EndAt           *time.Time `json:"end_at"`
	StartDate       *string    `json:"start_date"`
	StartHalf       *string    `json:"start_half"`
	EndDate         *string    `json:"end_date"`
	EndHalf         *string    `json:"end_half"`
	DurationSeconds int64      `json:"duration_seconds"`
	SubmittedAt     time.Time  `json:"submitted_at"`
}

// AttendanceCheckinPage is one page of punches ordered by CheckinAt. A nil
// NextCursor is the last page.
type AttendanceCheckinPage struct {
	Employees  []AttendanceCoverage `json:"employees"`
	Records    []AttendanceCheckin  `json:"records"`
	NextCursor *string              `json:"next_cursor"`
}

// AttendanceTripPage is one page of trips intersecting the window, ordered by
// start. A nil NextCursor is the last page.
type AttendanceTripPage struct {
	Employees  []AttendanceCoverage `json:"employees"`
	Records    []AttendanceTrip     `json:"records"`
	NextCursor *string              `json:"next_cursor"`
}

// AttendanceCorrection is one punch-correction (补卡) component of one
// applicant of one approval. PunchAt is the corrected punch instant; PunchDate
// is the civil date it belongs to in the WeCom time zone, nil for legacy
// corrections that do not state it; PunchState is the upstream exception text
// verbatim (for example 上班-未打卡). Status uses the TripStatus values; only
// TripStatusApproved is an approved correction. Whether it fills a missing
// on- or off-duty punch of a shift is the consumer's decision.
type AttendanceCorrection struct {
	ApprovalID  string    `json:"approval_id"`
	ItemID      string    `json:"item_id"`
	UserID      int64     `json:"user_id"`
	Status      int       `json:"status"`
	PunchAt     time.Time `json:"punch_at"`
	PunchDate   *string   `json:"punch_date"`
	PunchState  string    `json:"punch_state"`
	SubmittedAt time.Time `json:"submitted_at"`
}

// AttendanceCorrectionPage is one page of corrections whose PunchAt lies in
// the window, ordered by PunchAt. A nil NextCursor is the last page.
type AttendanceCorrectionPage struct {
	Employees  []AttendanceCoverage   `json:"employees"`
	Records    []AttendanceCorrection `json:"records"`
	NextCursor *string                `json:"next_cursor"`
}

type (
	AttendanceCheckinPageResponse    = Response[AttendanceCheckinPage]
	AttendanceTripPageResponse       = Response[AttendanceTripPage]
	AttendanceCorrectionPageResponse = Response[AttendanceCorrectionPage]
)
