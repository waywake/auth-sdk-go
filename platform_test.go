package auth

import (
	"context"
	"strings"
	"testing"
)

func TestPlatformIdentityChecks(t *testing.T) {
	ctx := context.Background()
	c, m := jsonMock(t, directoryUserBody)
	u, e := c.GetDirectoryUserByUsername(ctx, testMachineToken, "ALICE")
	if e != nil || u.Data.HWMCID != nil || m.only(t).token != bearer(testMachineToken) {
		t.Fatal(u, e)
	}
	for _, name := range []string{"", " a", "a\n", strings.Repeat("x", 61)} {
		if _, err := c.GetDirectoryUserByUsername(ctx, testMachineToken, name); err == nil {
			t.Fatal(name)
		}
	}
	for _, id := range []int64{-1, 0, 1 << 31} {
		if _, err := c.GetDirectoryUserByPlatformID(ctx, testMachineToken, id); err == nil {
			t.Fatal(id)
		}
	}
	if _, err := c.BindEmployeePlatformID(ctx, testMachineToken, 0, 42); err == nil {
		t.Fatal("bad user")
	}
	c, _ = jsonMock(t, directoryUserBody)
	if _, err := c.GetDirectoryUserByPlatformID(ctx, testMachineToken, 42); err == nil {
		t.Fatal("unbound user accepted")
	}
	c, _ = jsonMock(t, strings.Replace(directoryUserBody, `"id":7`, `"id":8,"enable":1,"hwmc_id":42`, 1))
	if _, err := c.BindEmployeePlatformID(ctx, testMachineToken, 7, 42); err == nil {
		t.Fatal("different user accepted")
	}
}
