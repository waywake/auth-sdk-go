package auth

import "time"

const (
	// MaxStorePageSize is the maximum number of stores returned in one page.
	MaxStorePageSize = 100
	// MaxStoreLookupKeys is the maximum number of external identities per lookup.
	MaxStoreLookupKeys = 100
	// MaxStoreID is the largest supported store or brand identifier.
	MaxStoreID int64 = 1<<53 - 1
)

// StoreStatus is the operational state of a store.
type StoreStatus string

const (
	StoreStatusPreparing StoreStatus = "preparing"
	StoreStatusOpen      StoreStatus = "open"
	StoreStatusSuspended StoreStatus = "suspended"
	StoreStatusClosed    StoreStatus = "closed"
)

// StoreRegion is a company operating region: single level and possibly
// spanning brands. It never widens the application's store range.
type StoreRegion struct {
	ID   int64  `json:"id"`
	Code string `json:"code"`
	Name string `json:"name"`
}

// Store describes a store inside the application's current brand/store range.
// Region is nil while the store is not assigned to a region.
type Store struct {
	ID       int64        `json:"id"`
	BrandID  int64        `json:"brand_id"`
	Region   *StoreRegion `json:"region"`
	Code     string       `json:"code"`
	Name     string       `json:"name"`
	Status   StoreStatus  `json:"status"`
	Location string       `json:"location"`
	Version  int64        `json:"version"`
}

// StorePage uses an opaque cursor rather than Page's numeric keyset cursor.
// When HasMore is true, pass Next unchanged as ListStoresParams.After with the
// same filters. A changed authorization policy requires restarting pagination.
type StorePage struct {
	Items   []Store `json:"items"`
	Next    string  `json:"next"`
	HasMore bool    `json:"has_more"`
}

// StoreReceivingAddress contains the store's configured delivery details.
type StoreReceivingAddress struct {
	StoreID                 int64  `json:"store_id"`
	Region                  string `json:"region"`
	Address                 string `json:"address"`
	ContactName             string `json:"contact_name"`
	ContactPhone            string `json:"contact_phone"`
	DeliveryTimeRequirement string `json:"delivery_time_requirement"`
	Version                 int64  `json:"version"`
}

// Store position codes. Part-time employees only hold
// StorePositionSalesAssociate. Area positions are never store positions.
const (
	StorePositionStoreManager           = "store_manager"            // 店经理
	StorePositionDeputyStoreManager     = "deputy_store_manager"     // 副店经理
	StorePositionSeniorRetailConsultant = "senior_retail_consultant" // 资深零售顾问
	StorePositionSalesAssociate         = "sales_associate"          // 零售顾问
	StorePositionRetailConsultantIntern = "retail_consultant_intern" // 零售顾问实习生
)

// EmploymentType is the employee's current company-wide employment type.
type EmploymentType string

const (
	EmploymentFullTime EmploymentType = "full_time"
	EmploymentPartTime EmploymentType = "part_time"
)

// StorePosition is an employee's active position within a store assignment.
// PositionCode is one of the StorePosition* codes; treat an unknown future
// code as an opaque value. Periods include StartedAt and exclude EndedAt; a
// nil EndedAt has no scheduled end.
type StorePosition struct {
	ID           int64      `json:"id"`
	PositionCode string     `json:"position_code"`
	StartedAt    time.Time  `json:"started_at"`
	EndedAt      *time.Time `json:"ended_at"`
}

// StoreAssignment is a visible employee relationship at EvaluatedAt. Kind is
// employment or receiving_contact; AssignmentType is primary or secondment for
// employment and empty for receiving_contact. EmploymentType is the employee's
// current company-wide type on employment relationships and nil on
// receiving_contact. Disabled employees can remain in the result, while
// departed employees are omitted. Positions is always an array and is empty
// for receiving contacts.
type StoreAssignment struct {
	// AreaManager identifies an active area manager appointment, not a store permission.
	AreaManager     bool            `json:"area_manager,omitempty"`
	ID              int64           `json:"id"`
	StoreID         int64           `json:"store_id"`
	UserID          int64           `json:"user_id"`
	Kind            string          `json:"kind"`
	AssignmentType  string          `json:"assignment_type"`
	EmploymentType  *EmploymentType `json:"employment_type"`
	StartedAt       time.Time       `json:"started_at"`
	EndedAt         *time.Time      `json:"ended_at"`
	Positions       []StorePosition `json:"positions"`
	EmployeeEnabled bool            `json:"employee_enabled"`
}

// StoreEmployees contains the currently visible relationships for one store.
// NextChangeAt is the next known change among visible relationships and
// positions; the server evaluates the entire result at EvaluatedAt.
type StoreEmployees struct {
	Items        []StoreAssignment `json:"items"`
	EvaluatedAt  time.Time         `json:"evaluated_at"`
	NextChangeAt *time.Time        `json:"next_change_at"`
}

// StorePlacement combines a store with the employee's active relationship.
type StorePlacement struct {
	Store      Store           `json:"store"`
	Assignment StoreAssignment `json:"assignment"`
}

// EmployeeStores groups an employee's visible relationships at EvaluatedAt.
// A nil PrimaryStore means no visible primary store; it does not disclose
// whether an out-of-scope primary store exists.
type EmployeeStores struct {
	// AreaManagerStoreIDs is the current, application-scoped set of stores
	// covered by area manager appointments. It grants no editing privileges.
	AreaManagerStoreIDs []int64          `json:"area_manager_store_ids,omitempty"`
	UserID              int64            `json:"user_id"`
	PrimaryStore        *StorePlacement  `json:"primary_store"`
	Secondments         []StorePlacement `json:"secondments"`
	OtherRelations      []StorePlacement `json:"other_relations"`
	EvaluatedAt         time.Time        `json:"evaluated_at"`
	NextChangeAt        *time.Time       `json:"next_change_at"`
}

// ExternalStoreKey identifies a store in an external system. The server trims
// and uppercases Provider and Namespace. TenantKey and ExternalID are opaque,
// case-sensitive values and cannot contain surrounding whitespace.
type ExternalStoreKey struct {
	Provider   string `json:"provider"`
	TenantKey  string `json:"tenant_key"`
	Namespace  string `json:"namespace"`
	ExternalID string `json:"external_id"`
}

// ExternalStoreBinding identifies a visible store and the binding's version.
type ExternalStoreBinding struct {
	StoreID int64 `json:"store_id"`
	Version int64 `json:"version"`
}

// ExternalStoreLookup preserves request order and echoes the normalized
// identity. Binding is nil when the identity is unbound, missing or hidden.
type ExternalStoreLookup struct {
	Identity ExternalStoreKey      `json:"identity"`
	Binding  *ExternalStoreBinding `json:"binding"`
}

type (
	StoreResponse     = Response[Store]
	StorePageResponse = Response[StorePage]
	// StoreReceivingAddressResponse has nil Data when no address is configured.
	StoreReceivingAddressResponse = Response[*StoreReceivingAddress]
	StoreEmployeesResponse        = Response[StoreEmployees]
	EmployeeStoresResponse        = Response[EmployeeStores]
	ExternalStoreLookupResponse   = Response[[]ExternalStoreLookup]
)
