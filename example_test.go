package auth_test

import (
	"context"
	"fmt"
	"time"

	auth "github.com/waywake/auth-sdk-go"
)

func ExampleClient_AuthorizeURL() {
	client, err := auth.NewClient(auth.Config{BaseURL: "https://auth.example.com", ClientID: 42})
	if err != nil {
		panic(err)
	}
	challenge, err := auth.CodeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if err != nil {
		panic(err)
	}
	loginURL, err := client.AuthorizeURL(auth.AuthorizeParams{
		RedirectURI: "https://app.example.com/callback", Scopes: []auth.Scope{auth.ScopeProfileRead},
		State: "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG", CodeChallenge: challenge,
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(loginURL)
	// Output: https://auth.example.com/openapi/v1/oauth/authorize?client_id=42&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&response_type=code&scope=profile%3Aread&state=0123456789abcdefghijklmnopqrstuvwxyzABCDEFG
}

func ExampleCodeChallenge() {
	challenge, err := auth.CodeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if err != nil {
		panic(err)
	}
	fmt.Println(challenge)
	// Output: E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
}

// A webhook receiver authenticates a delivery over the raw request body and the
// signed timestamp header, within a tolerance window.
func ExampleVerifyWebhookSignature() {
	secret := []byte("oaw_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG")
	body := []byte(`{"id":20,"type":"user.updated"}`)
	timestamp := int64(1790000000)
	signature := auth.SignWebhookSignature(secret, timestamp, body)
	fmt.Println(signature)
	at := time.Unix(timestamp, 0)
	fmt.Println(auth.VerifyWebhookSignature(secret, body, timestamp, signature, at, auth.DefaultWebhookTolerance))
	fmt.Println(auth.VerifyWebhookSignature(secret, body, timestamp, signature, at.Add(time.Hour), auth.DefaultWebhookTolerance))
	// Output:
	// v1=af8f6d9f03d42a8676cc6a23587da4550e5701e3c3875d10d25f6a864032e0ca
	// true
	// false
}

// Reading one month of punches for a batch of employees: repeat the identical
// query with the previous NextCursor until it is nil, and use Coverage to tell
// a synchronized empty day from a day that was never synchronized. The example
// needs a live server and is compiled, not run.
func ExampleClient_QueryAttendanceCheckins() {
	ctx := context.Background()
	client, err := auth.NewClient(auth.Config{BaseURL: "https://auth.example.com", ClientID: 42})
	if err != nil {
		panic(err)
	}
	machineToken := "" // From ClientCredentials with auth.ScopeAttendanceCheckinsRead.
	shanghai := time.FixedZone("Asia/Shanghai", 8*3600)
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, shanghai)
	query := auth.AttendanceQuery{UserIDs: []int64{7, 9}, From: from, To: from.AddDate(0, 1, 0), Limit: auth.MaxAttendanceLimit}
	for {
		page, err := client.QueryAttendanceCheckins(ctx, machineToken, query)
		if err != nil {
			panic(err)
		}
		for _, employee := range page.Data.Employees {
			if employee.Coverage != auth.AttendanceCoverageComplete {
				// Only employee.CompleteRanges are facts; elsewhere a missing
				// punch is unknown, not an absence.
				fmt.Println(employee.UserID, employee.Coverage, len(employee.CompleteRanges))
			}
		}
		for _, punch := range page.Data.Records {
			fmt.Println(punch.RecordID, punch.UserID, punch.CheckinAt.In(shanghai), punch.Category)
		}
		if page.Data.NextCursor == nil {
			break
		}
		query.Cursor = *page.Data.NextCursor
	}
}
