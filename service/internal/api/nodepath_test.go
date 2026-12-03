package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// A node's trail runs from the top of the drive for its owner, and from the
// shared folder for someone it was shared with, who learns nothing of what is
// above it.
func TestNodePath(t *testing.T) {
	ts, _ := newTestServer(t)
	const owner, friend, stranger = "user-1", "user-2", "user-3"
	tenantID, rootFile, _ := ownerTenantWithFile(t, ts.URL, owner)
	private := mkFolder(t, ts.URL, tenantID, owner, "private", "")
	shared := mkFolder(t, ts.URL, tenantID, owner, "shared", private)
	inner := mkFolder(t, ts.URL, tenantID, owner, "inner", shared)

	path := func(sub, node string) (int, string) {
		t.Helper()
		code, b := doReq(t, bearerReq(t, "GET", fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/path", ts.URL, tenantID, node), sub, ""))
		if code != http.StatusOK {
			return code, string(b)
		}
		var ns []nodeJSON
		if err := json.Unmarshal(b, &ns); err != nil {
			t.Fatal(err)
		}
		names := make([]string, 0, len(ns))
		for _, n := range ns {
			names = append(names, n.Name)
		}
		return code, strings.Join(names, "/")
	}

	if code, got := path(owner, inner); code != 200 || got != "private/shared/inner" {
		t.Fatalf("owner: %d %s", code, got)
	}
	if code, got := path(owner, rootFile); code != 200 || got != "shared.txt" {
		t.Fatalf("a file at the top: %d %s", code, got)
	}
	if code, _ := path(friend, inner); code != http.StatusForbidden {
		t.Fatalf("before the share: %d", code)
	}
	if code, b := doReq(t, bearerReq(t, "POST", fmt.Sprintf("%s/v1/tenants/%s/nodes/%s/grants", ts.URL, tenantID, shared), owner,
		`{"subject":"subject:`+friend+`","scope":["read"]}`)); code != http.StatusCreated {
		t.Fatalf("share: %d %s", code, b)
	}
	if code, got := path(friend, inner); code != 200 || got != "shared/inner" {
		t.Fatalf("recipient: %d %s", code, got)
	}
	for _, node := range []string{private, rootFile, "no-such-node"} {
		if code, b := path(friend, node); code != http.StatusForbidden {
			t.Fatalf("recipient, %s: %d %s", node, code, b)
		}
	}
	if code, _ := path(stranger, inner); code != http.StatusForbidden {
		t.Fatalf("stranger: %d", code)
	}
	if code, _ := path(owner, "no-such-node"); code != http.StatusNotFound {
		t.Fatalf("unknown node: %d", code)
	}
}
