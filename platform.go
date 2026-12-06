package auth

import (
	"context"
	"net/http"
	"strings"
	"unicode/utf8"
)

type platformRequest struct {
	UserID   int64  `json:"user_id,omitempty"`
	HWMCID   int64  `json:"hwmc_id,omitempty"`
	Username string `json:"username,omitempty"`
}

// GetDirectoryUserByPlatformID resolves a positive hwmc_id within the current directory range.
// Requires directory:read and platform:read.
func (c *Client) GetDirectoryUserByPlatformID(ctx context.Context, token string, platformID int64) (*DirectoryUserResponse, error) {
	return c.platformUser(ctx, token, "by-platform-id", platformRequest{HWMCID: platformID})
}

// GetDirectoryUserByUsername matches the account exactly, ignoring case.
// Requires directory:read and platform:read.
func (c *Client) GetDirectoryUserByUsername(ctx context.Context, token, username string) (*DirectoryUserResponse, error) {
	if username == "" || strings.TrimSpace(username) != username || !utf8.ValidString(username) || utf8.RuneCountInString(username) > 60 || strings.ContainsAny(username, "\x00\r\n") {
		return nil, invalid("username", "invalid account")
	}
	return c.platformUser(ctx, token, "by-username", platformRequest{Username: username})
}

// BindEmployeePlatformID binds a platform ID once. Repeating the same pair is safe.
// Requires directory:read, platform:read and platform:write. Conflicts return HTTP 409.
func (c *Client) BindEmployeePlatformID(ctx context.Context, token string, userID, platformID int64) (*DirectoryUserResponse, error) {
	if userID <= 0 || userID > 1<<32-1 {
		return nil, invalid("userID", "outside employee range")
	}
	return c.platformUser(ctx, token, "bind-platform-id", platformRequest{UserID: userID, HWMCID: platformID})
}
func (c *Client) platformUser(ctx context.Context, token, path string, input platformRequest) (*DirectoryUserResponse, error) {
	if input.Username == "" && (input.HWMCID < 1 || input.HWMCID > 1<<31-1) {
		return nil, invalid("hwmc_id", "outside platform range")
	}
	body, err := jsonBody(input)
	if err != nil {
		return nil, err
	}
	res, err := readResource[DirectoryUser](ctx, c, request{method: http.MethodPost, path: "/directory/users/" + path, contentType: jsonContentType, body: body, cred: credentialMachineToken, token: token})
	if err != nil {
		return nil, err
	}
	u := res.Data
	if u.ID < 1 || u.ID > 1<<32-1 || u.Enable < 0 || u.Enable > 1 || u.HWMCID != nil && (*u.HWMCID < 1 || *u.HWMCID > 1<<31-1) ||
		input.UserID != 0 && (u.ID != input.UserID || u.Enable != 1) || input.HWMCID != 0 && (u.HWMCID == nil || *u.HWMCID != input.HWMCID) || input.Username != "" && !strings.EqualFold(input.Username, u.Username) {
		return nil, invalidResponse("unexpected platform identity")
	}
	return res, nil
}
